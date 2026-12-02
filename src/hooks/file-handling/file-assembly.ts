import { toast } from "sonner";
import { SignalType } from "../../lib/types/signal-types";
import { Message } from '../../components/chat/messaging/types';
import { dispatchCanceledEvent, detectMimeType, releaseFileEntry } from "../../lib/utils/file-utils";
import type { ExtendedFileState } from "../../lib/types/file-types";
import { deliveryReceiptOutbox } from '../../lib/signals/delivery-receipt-outbox';
import { PROTOCOL_KEYS } from '../../lib/config/protocol-keys';
import type { SecureDB } from '../../lib/database/secureDB';
import { MAX_FILE_SIZE } from '../../lib/constants';
import { bytesToHex } from '../../../shared/bytes.js';

function assembleFileBytes(fileEntry: ExtendedFileState): Uint8Array | null {
  const size = fileEntry.fileSize ?? 0;
  if (!Number.isSafeInteger(size) || size <= 0 || size > MAX_FILE_SIZE ||
      fileEntry.decryptedChunks.length !== fileEntry.totalChunks) return null;
  let total = 0;
  for (const part of fileEntry.decryptedChunks) {
    if (!(part instanceof Uint8Array)) return null;
    total += part.byteLength;
  }
  if (total !== size) return null;
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const part of fileEntry.decryptedChunks as Uint8Array[]) {
    bytes.set(part, offset);
    offset += part.byteLength;
  }
  return bytes;
}

export const deriveIncomingFileMessageId = async (from: string, wireMessageId: string): Promise<string> => {
  const input = new TextEncoder().encode(`${PROTOCOL_KEYS.INCOMING_FILE_MESSAGE_ID}\0${from}\0${wireMessageId}`);
  let digest: Uint8Array | null = null;
  try {
    digest = new Uint8Array(await crypto.subtle.digest('SHA-384', input));
    return `file-${bytesToHex(digest)}`;
  } finally {
    input.fill(0);
    digest?.fill(0);
  }
};

// Create file message
export const createFileMessage = (
  fileEntry: ExtendedFileState,
  fileSize: number,
  from: string,
  messageId: string,
  toUser?: string,
): Message => {
  const detectedMime = detectMimeType(fileEntry.safeFilename);
  return {
    id: messageId,
    content: '',
    sender: from,
    recipient: toUser,
    timestamp: new Date(),
    isCurrentUser: false,
    isSystemMessage: false,
    type: SignalType.FILE_MESSAGE,
    filename: fileEntry.safeFilename,
    fileSize,
    mimeType: detectedMime,
    encrypted: true,
    p2p: fileEntry.transport === 'p2p',
    transport: fileEntry.transport,
    receipt: { delivered: false, read: false },
    wireMessageId: fileEntry.messageId,
  };
};


export const completeFileTransfer = async (
  fileEntry: ExtendedFileState,
  from: string,
  toUser: string | undefined,
  secureDB: SecureDB,
  onNewMessage: (message: Message) => void,
  isCurrent: () => boolean
): Promise<{ assembled: boolean; durablySaved: boolean }> => {
  if (!isCurrent() || !fileEntry.messageId) return { assembled: false, durablySaved: false };
  const messageId = await deriveIncomingFileMessageId(from, fileEntry.messageId);
  if (!isCurrent()) return { assembled: false, durablySaved: false };
  const fileBytes = assembleFileBytes(fileEntry);
  if (!fileBytes) return { assembled: false, durablySaved: false };
  const message = createFileMessage(fileEntry, fileBytes.byteLength, from, messageId, toUser);
  let durablySaved = false;
  let duplicate = false;
  try {
    const saveResult = await secureDB.storeFileMessage(
      { ...message, timestamp: message.timestamp.getTime() },
      fileBytes
    );
    durablySaved = !!saveResult?.success;
    duplicate = !!saveResult?.duplicate;
    if (isCurrent() && !saveResult?.success && saveResult?.quotaExceeded) {
      toast.warning('Storage limit reached. File delivery is paused until space is available.', {
        duration: 5000
      });
    }
  } catch {
  } finally {
    fileBytes.fill(0);
  }

  if (!isCurrent()) {
    return { assembled: false, durablySaved: false };
  }

  if (!durablySaved) {
    return { assembled: true, durablySaved: false };
  }

  if (!toUser || !fileEntry.messageId) return { assembled: true, durablySaved: false };
  try {
    if (!await deliveryReceiptOutbox.queueDelivery(toUser, from, fileEntry.messageId)) {
      return { assembled: true, durablySaved: false };
    }
  } catch {
    return { assembled: true, durablySaved: false };
  }

  if (isCurrent() && !duplicate) onNewMessage(message);

  return { assembled: true, durablySaved };
};

// Handle failed file assembly
export const handleAssemblyFailure = (
  fileEntry: ExtendedFileState,
  fileKey: string,
  store: Record<string, any>,
  from: string,
  reason: string,
  setLoginError: (err: string) => void,
  errorMessage: string
): void => {
  releaseFileEntry(fileEntry);
  delete store[fileKey];
  setLoginError(errorMessage);
  dispatchCanceledEvent({ from, filename: fileEntry.safeFilename, reason });
};
