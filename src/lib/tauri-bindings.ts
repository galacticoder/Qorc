/**
 * Tauri API Bindings
 * Tauri TypeScript bindings for all commands
 */

import { sleep } from './runtime/sleep';
import { Channel, invoke, SERIALIZE_TO_IPC_FN } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { Base64 } from './cryptography/base64';
import { PROTOCOL_KEYS } from './config/protocol-keys';
import { isAndroidPlatform } from './runtime/platform';
import { scopedStorageContext } from './security/scoped-storage-context';
import { receiveCallbackBytes, receiveCallbackJson, type ByteCallbackChunk } from './runtime/callback-bytes';
import {
  ANONYMOUS_CALLBACK_MAX_CHUNK_BYTES,
  WS_FIXED_MESSAGE_SIZE_BYTES,
  CALL_AUDIO_FRAME_BYTES,
  CALL_AUDIO_FRAME_SAMPLES,
  CALL_AUDIO_SAMPLE_RATE_HZ,
  TAURI_BINDINGS_BYTES_BYTES_EXPECTED,
  TAURI_BINDINGS_PARSE_NATIVE_CAMERA_FRAME_BYTES_BYTES_EXPECTED,
  TAURI_BINDINGS_BYTES_BYTES_MINIMUM,
  TAURI_BINDINGS_BYTES_BYTES_LIMIT,
  TAURI_BINDINGS_WIDTH_LIMIT,
  TAURI_BINDINGS_HEIGHT_LIMIT,
  TAURI_BINDINGS_PARSE_NATIVE_CAMERA_FRAME_HEIGHT_LIMIT,
  TAURI_BINDINGS_JPEG_BYTES_MINIMUM,
  TAURI_BINDINGS_FETCH_TIMEOUT_MS,
  TAURI_BINDINGS_ON_WS_BINARY_DELAY_MS,
  TAURI_BINDINGS_ON_P2_PMESSAGE_DELAY_MS,
} from './constants';
import type { AudioLaneTelemetry } from './transport/secure-transport';

function invokeJsonResponse<T>(command: string, args: Record<string, unknown> = {}): Promise<T> {
    if (!isAndroidPlatform()) return invoke<T>(command, args);
    return receiveCallbackJson<T>(onChunk => invoke<number>(`${command}_channel`, {
        ...args, onChunk: new Channel<ByteCallbackChunk>(onChunk),
    }));
}

function serializeJsonForNative(value: unknown): string {
    const encoded = JSON.stringify(value);
    if (typeof encoded !== 'string') throw new Error('Value is not JSON serializable');
    return encoded;
}

export interface NativeCameraDevice {
    device_id: string;
    label: string;
}

export interface NativeCameraFrame {
    sequence: number;
    capturedAt: number;
    width: number;
    height: number;
    frameRate: number;
    enabled: boolean;
    jpeg: Uint8Array<ArrayBuffer>;
}

export interface NativeMicrophoneDevice {
    device_id: string;
    label: string;
}

export interface NativeMicrophoneFrame {
    sequence: number;
    capturedAt: number;
    enabled: boolean;
    pcm: Uint8Array;
}

const parseNativeMicrophoneFrame = (value: ArrayBuffer): NativeMicrophoneFrame | null => {
    const bytes = new Uint8Array(value);
    if (bytes.byteLength === TAURI_BINDINGS_BYTES_BYTES_EXPECTED && bytes.every(byte => byte === 0)) return null;
    if (bytes.byteLength !== 24 + CALL_AUDIO_FRAME_BYTES) {
        throw new Error('Invalid native microphone frame length');
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const sequence = view.getUint32(4, false);
    const capturedAt = Number(view.getBigUint64(8, false));
    if (
        view.getUint8(0) !== 1 || view.getUint8(1) > 1 ||
        view.getUint16(2, false) !== 0 || view.getUint32(16, false) !== CALL_AUDIO_SAMPLE_RATE_HZ ||
        view.getUint16(20, false) !== CALL_AUDIO_FRAME_SAMPLES || view.getUint16(22, false) !== 0 ||
        sequence === 0 || !Number.isSafeInteger(capturedAt) || capturedAt <= 0
    ) {
        throw new Error('Invalid native microphone frame');
    }
    return {
        sequence,
        capturedAt,
        enabled: view.getUint8(1) === 1,
        pcm: bytes.subarray(24),
    };
};

const parseNativeCameraFrame = (value: ArrayBuffer): NativeCameraFrame | null => {
    const bytes = new Uint8Array(value);
    if (bytes.byteLength === TAURI_BINDINGS_PARSE_NATIVE_CAMERA_FRAME_BYTES_BYTES_EXPECTED && bytes.every(byte => byte === 0)) return null;
    if (bytes.byteLength < TAURI_BINDINGS_BYTES_BYTES_MINIMUM || bytes.byteLength > TAURI_BINDINGS_BYTES_BYTES_LIMIT) {
        throw new Error('Invalid native camera frame length');
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const sequence = Number(view.getBigUint64(4, false));
    const capturedAt = Number(view.getBigUint64(12, false));
    const width = view.getUint16(20, false);
    const height = view.getUint16(22, false);
    const payloadLength = view.getUint32(24, false);
    const frameRate = view.getUint16(28, false);
    const jpeg = bytes.subarray(32);
    const enabled = view.getUint8(2) === 1;
    if (
        view.getUint8(0) !== 2 || view.getUint8(1) !== 1 || view.getUint8(2) > 1 ||
        view.getUint8(3) !== 0 || view.getUint16(30, false) !== 0 ||
        !Number.isSafeInteger(sequence) || sequence <= 0 ||
        !Number.isSafeInteger(capturedAt) || capturedAt <= 0 ||
        width < 2 || height < 2 || width > TAURI_BINDINGS_WIDTH_LIMIT || height > TAURI_BINDINGS_HEIGHT_LIMIT ||
        frameRate < 1 || frameRate > 60 ||
        width * height > TAURI_BINDINGS_PARSE_NATIVE_CAMERA_FRAME_HEIGHT_LIMIT || payloadLength !== jpeg.byteLength ||
        (enabled
            ? jpeg.byteLength < TAURI_BINDINGS_JPEG_BYTES_MINIMUM || jpeg[0] !== 0xff || jpeg[1] !== 0xd8 ||
              jpeg[jpeg.byteLength - 2] !== 0xff || jpeg[jpeg.byteLength - 1] !== 0xd9
            : jpeg.byteLength !== 0)
    ) {
        throw new Error('Invalid native camera frame');
    }
    return {
        sequence,
        capturedAt,
        width,
        height,
        frameRate,
        enabled,
        jpeg,
    };
};

export interface TorStatus {
    is_running: boolean;
    process_id: number | null;
    socks_port: number;
    control_port: number;
    bootstrapped: boolean;
    bootstrap_progress: number;
}

export interface SignedPreKeyInfo {
    keyId: number;
    publicKeyBase64: string;
    signatureBase64: string;
}

export interface MlKemPreKeyInfo {
    keyId: number;
    publicKeyBase64: string;
    signatureBase64: string;
}

export interface StaticMlKemKey {
    publicKeyBase64: string;
    signatureBase64: string;
}

export interface PreKeyBundle {
    registrationId: number;
    deviceId: number;
    identityKeyBase64: string;
    signedPreKey: SignedPreKeyInfo;
    mlKemPreKey: MlKemPreKeyInfo;
    staticMlKem: StaticMlKemKey;
}

export interface PQEnvelopeAlgorithms {
    kem: string;
    kdf: string;
    aead: string;
}

export interface PQEnvelope {
    version: string;
    algorithms: PQEnvelopeAlgorithms;
    kemCiphertext: string;
    nonce: string;
    ciphertext: string;
    salt: string;
}

export interface EncryptedMessage {
    messageType: number;
    pqEnvelope: PQEnvelope;
}

export interface DecryptResult {
    success: boolean;
    plaintext: string | null;
    content_ref: string | null;
    error: string | null;
    requires_key_refresh: boolean | null;
    pending_id: string | null;
}

export interface PendingDecryptedMessage {
    pendingId: string;
    fromUsername: string;
    senderIdentityKey: string;
    identityRootFingerprint: string;
    identityBundleFingerprint: string;
    transportMessageId: string;
    applicationType: string;
    plaintext: string;
    contentRef: string | null;
}

export interface NativeMessageContentCommitResult {
    stored: boolean;
    duplicate: boolean;
}

export interface NativeRenderedMessageContent {
    pngBase64: string;
    width: number;
    height: number;
}

export interface NativeMessageLinkTarget {
    url: string;
    displayUrl: string;
    host: string;
}

export interface NativeLinkPreview extends NativeMessageLinkTarget {
    title: string | null;
    description: string | null;
    imageDataUrl: string | null;
}

export interface AuthPowBatchResult {
    solution: string | null;
    nextNonce: string;
    iterations: number;
}

export interface NativeAccountPublicKeys {
    kyberPublicBase64: string;
    dilithiumPublicBase64: string;
    x25519PublicBase64: string;
    accountRootPublicBase64: string;
    recoveryPublicBase64: string;
}

export interface NativeAccountOpenResult {
    created: boolean;
    publicKeys: NativeAccountPublicKeys;
}

export interface NativeHybridPlaintext {
    routing: {
        to: string;
        from: string;
        type: string;
        timestamp: number;
        size: number;
    };
    payloadType: 'text' | 'json' | 'binary';
    payloadBase64: string;
}

export const account = {
    open: (
        accountOwner: string,
        username: string,
        password: string,
        passphrase: string,
    ) => invokeJsonResponse<NativeAccountOpenResult>('account_open', {
        accountOwner,
        username,
        password,
        passphrase,
    }),
    publicKeys: () => invokeJsonResponse<NativeAccountPublicKeys>('account_public_keys'),
    isUnlocked: (accountOwner: string) =>
        invoke<boolean>('account_is_unlocked', { accountOwner }),
    sign: (purpose: string, message: Uint8Array) =>
        invoke<string>('account_sign', {
            purpose,
            messageBase64: Base64.arrayBufferToBase64(message),
        }),
    p2pHandshakeSecrets: (
        kemCiphertext: Uint8Array,
        peerX25519Public: Uint8Array,
    ) => invoke<{ pqSecretBase64: string; x25519SecretBase64: string }>(
        'account_p2p_handshake_secrets',
        {
            kemCiphertextBase64: Base64.arrayBufferToBase64(kemCiphertext),
            peerX25519PublicBase64: Base64.arrayBufferToBase64(peerX25519Public),
        },
    ),
    discoveryPublication: (
        serverScope: string,
        publicationWindow: number,
        purpose: 'id' | 'padding',
        counter = 0,
    ) => invoke<string>('account_discovery_publication', {
        serverScope,
        publicationWindow,
        purpose,
        counter,
    }),
    decryptHybrid: (envelope: unknown, expectedSenderPublic: string) =>
        invoke<NativeHybridPlaintext>('account_decrypt_hybrid', {
            envelopeJson: serializeJsonForNative(envelope),
            expectedSenderPublic,
        }),
    openSealedEnvelope: (envelope: unknown) =>
        invoke<{ from: string; payload: unknown } | null>('account_open_sealed_envelope', {
            envelopeJson: serializeJsonForNative(envelope),
        }),
    tokenVaultLoad: (serverScope: string, vaultKind: 'working' | 'resume') =>
        invoke<string | null>('account_token_vault_load', { serverScope, vaultKind }),
    tokenVaultStore: (
        serverScope: string,
        vaultKind: 'working' | 'resume',
        plaintextJson: string,
    ) => invoke<boolean>('account_token_vault_store', { serverScope, vaultKind, plaintextJson }),
    tokenVaultRemove: (serverScope: string, vaultKind: 'working' | 'resume') =>
        invoke<boolean>('account_token_vault_remove', { serverScope, vaultKind }),
    lock: (accountOwner: string, options?: { purgeTokens: boolean; serverScope: string | null }) =>
        invoke<boolean>('account_lock', { accountOwner, ...options }),
    clearLocalData: (accountOwner: string, serverScope: string) =>
        invoke<boolean>('account_clear_local_data', { accountOwner, serverScope }),
    resetAllLocalData: (accountOwner: string) =>
        invoke<boolean>('app_reset_all_local_data', { accountOwner }),
};

export const storage = {
    get: (key: string) => invoke<string | null>('secure_get', { key, ownership: scopedStorageContext(key) }),
    set: (key: string, value: string) => invoke<boolean>('secure_set', { key, value, ownership: scopedStorageContext(key) }),
    remove: (key: string) => invoke<boolean>('secure_remove', { key, ownership: scopedStorageContext(key) }),
    has: (key: string) => invoke<boolean>('secure_has', { key, ownership: scopedStorageContext(key) }),
};

export const authPow = {
    solveBatch: (
        seedBase64: string,
        difficulty: number,
        startNonceBase64: string,
        maxIterations: number
    ) => invoke<AuthPowBatchResult>('auth_pow_solve_batch', {
        seedBase64,
        difficulty,
        startNonceBase64,
        maxIterations
    })
};

export const tor = {
    configure: (config: string) => invoke<boolean>('tor_configure', { config: { config } }),
    start: () => invoke<{ success: boolean; starting?: boolean; error?: string }>('tor_start'),
    stop: () => invoke<boolean>('tor_stop'),
    status: () => invoke<TorStatus>('tor_status'),
    verifyConnection: () => invoke<{ success: boolean; ip_address?: string; error?: string }>('tor_verify_connection'),
};

export const signal = {
    // Sessions
    createPreKeyBundle: (username: string) => invoke<PreKeyBundle>('signal_create_prekey_bundle', { username }),
    processVerifiedPreKeyBundle: async (selfUsername: string, peerUsername: string, bundle: PreKeyBundle) => {
        await invoke<boolean>('signal_install_transparency_verified_peer_identity', {
            selfUsername,
            peerUsername,
            newIdentityKey: bundle.identityKeyBase64,
        });
        return invoke<boolean>('signal_process_prekey_bundle', {
            selfUsername,
            peerUsername,
            bundleJson: serializeJsonForNative(bundle),
        });
    },
    hasSession: (selfUsername: string, peerUsername: string) =>
        invoke<boolean>('signal_has_session', { selfUsername, peerUsername }),
    hasPeerStaticMlkemKey: (selfUsername: string, peerUsername: string) =>
        invoke<boolean>('signal_has_peer_static_mlkem_key', { selfUsername, peerUsername }),
    deleteAllSessions: (selfUsername: string, peerUsername: string) =>
        invoke<boolean>('signal_delete_all_sessions', { selfUsername, peerUsername }),

    // Encryption
    encrypt: (fromUsername: string, toUsername: string, plaintext: string) =>
        invoke<EncryptedMessage>('signal_encrypt', { fromUsername, toUsername, plaintext }),
    encryptContentRef: (
        fromUsername: string,
        toUsername: string,
        plaintextTemplate: string,
        contentRef: string,
    ) => invoke<EncryptedMessage>('signal_encrypt_content_ref', {
        fromUsername,
        toUsername,
        plaintextTemplate,
        contentRef,
    }),
    decrypt: (
        fromUsername: string,
        toUsername: string,
        encrypted: EncryptedMessage,
        transportMessageId: string,
        applicationType: string,
        identityRootFingerprint: string,
        identityBundleFingerprint: string,
    ) =>
        invoke<DecryptResult>('signal_decrypt', {
            fromUsername,
            toUsername,
            encryptedJson: serializeJsonForNative(encrypted),
            transportMessageId,
            applicationType,
            identityRootFingerprint,
            identityBundleFingerprint,
        }),
    listPendingDecrypts: (username: string) =>
        invoke<PendingDecryptedMessage[]>('signal_list_pending_decrypts', { username }),
    ackPendingDecrypts: (username: string, pendingIds: string[]) =>
        invoke<boolean>('signal_ack_pending_decrypts', {
            username,
            pendingIdsJson: serializeJsonForNative(pendingIds),
        }),

    // Keys
    installTransparencyVerifiedPeerIdentity: (selfUsername: string, peerUsername: string, newIdentityKey: string) =>
        invoke<boolean>('signal_install_transparency_verified_peer_identity', { selfUsername, peerUsername, newIdentityKey }),
    revokeTransparencyPeerIdentity: (selfUsername: string, peerUsername: string) =>
        invoke<boolean>('signal_revoke_transparency_peer_identity', { selfUsername, peerUsername }),
    peekPreKeyIdentity: (fromUsername: string, toUsername: string, encrypted: EncryptedMessage) =>
        invoke<string | null>('signal_peek_prekey_identity', {
            fromUsername,
            toUsername,
            encryptedJson: serializeJsonForNative(encrypted),
        }),
    initStorage: (username: string) => invoke<boolean>('signal_init_storage', { username }),
};

export const nativeMessageContent = {
    storeOutgoing: (
        storageId: string,
        content: string,
        recipient: string,
        applicationType: 'message' | 'edit-message',
        wireMessageId: string,
        overwrite = false,
    ) =>
        invoke<NativeMessageContentCommitResult>('message_content_store_outgoing', {
            storageId,
            content,
            recipient,
            applicationType,
            wireMessageId,
            overwrite,
        }),
    commitPending: (
        username: string,
        pendingId: string,
        expectedWireMessageId: string,
        storageId: string,
        overwrite = false,
    ) => invoke<NativeMessageContentCommitResult>('message_content_commit_pending', {
        username,
        pendingId,
        expectedWireMessageId,
        storageId,
        overwrite,
    }),
    has: (storageId: string) => invoke<boolean>('message_content_has', { storageId }),
    render: (storageId: string, maxWidth: number, fontSize: number, color: string, singleLine: boolean, maxLines: number, pixelRatio: number) =>
        invoke<NativeRenderedMessageContent>('message_content_render', {
            storageId,
            maxWidth,
            fontSize,
            color,
            singleLine,
            maxLines,
            pixelRatio,
        }),
    linkTargets: (storageId: string) =>
        invoke<NativeMessageLinkTarget[]>('message_content_link_targets', { storageId }),
    fetchLinkPreview: (url: string) =>
        invoke<NativeLinkPreview>('message_link_preview_fetch', { url }),
    cloneForDisplay: (sourceId: string, targetId: string, overwrite = false) =>
        invoke<NativeMessageContentCommitResult>('message_content_clone_for_display', {
            sourceId,
            targetId,
            overwrite,
        }),
    copy: (storageId: string) => invoke<boolean>('message_content_copy', { storageId }),
    revokeSend: (storageId: string) => invoke<boolean>('message_content_revoke_send', { storageId }),
    delete: (storageId: string) => invoke<boolean>('message_content_delete', { storageId }),
};

export const websocket = {
    connect: () => invoke<{ success: boolean; already_connected?: boolean; new_connection?: boolean; connectionToken?: number; error?: string }>('ws_connect'),
    disconnect: (connectionToken?: number) => invoke<boolean>('ws_disconnect', { connectionToken }),
    rotateSocksIdentity: () => invoke<void>('ws_rotate_socks_identity'),
    send: (payloadJson: string, connectionToken: number) =>
        invoke<{ success: boolean; queued?: boolean; error?: string }>('ws_send', { payloadJson, connectionToken }),
    sendBinary: (cell: Uint8Array, connectionToken: number) =>
        invoke<{ success: boolean; queued?: boolean; error?: string }>('ws_send_binary', cell, {
            headers: { 'x-qorc-ws-token': String(connectionToken) },
        }),
    setServerUrl: (url: string) => invoke<void>('ws_set_server_url', { url }),
    getServerUrl: () => invoke<string | null>('ws_get_server_url'),
    getState: () => invoke<{ connected: boolean; connecting: boolean; queue_size: number; connectionToken?: number }>('ws_get_state'),
    syncTorState: () => invoke<boolean>('ws_sync_tor_state'),
};

export interface NativePirQuery {
    sessionId: number;
    query: string;
    pubParams: string;
}

export const pir = {
    generateQuery: (count: number, entryBytes: number, targetRow: number) =>
        invokeJsonResponse<NativePirQuery>('pir_generate_query', { count, entryBytes, targetRow }),
    decodeResponse: (response: string, sessionId: number) =>
        invoke<string>('pir_decode_response', { response, sessionId }),
    generateBatchQuery: (count: number, entryBytes: number, targetRows: number[]) =>
        invokeJsonResponse<NativePirQuery>('pir_generate_batch_query', { count, entryBytes, targetRows }),
    decodeBatchResponse: (response: string, sessionId: number) =>
        invoke<string>('pir_decode_batch_response', { response, sessionId }),
    discardQuery: (sessionId: number) =>
        invoke<void>('pir_discard_query', { sessionId }),
};

export interface NativeAudioPlaybackInfo {
    queuedMs: number;
    level: number;
    underruns: number;
    underrunMs: number;
}

export const audioCodec = {
    start: (sessionId: string) => invoke<boolean>('audio_opus_start', { sessionId }),
    stop: (sessionId: string) => invoke<boolean>('audio_opus_stop', { sessionId }),
    encode: (sessionId: string, pcm: Uint8Array) =>
        invoke<ArrayBuffer>('audio_opus_encode', pcm, {
            headers: { 'x-qorc-audio-session': sessionId },
        }).then(value => new Uint8Array(value)),
    decodeToPlayback: (sessionId: string, packet: Uint8Array, fec = false) =>
        invoke<NativeAudioPlaybackInfo>('audio_opus_decode_playback', packet, {
            headers: {
                'x-qorc-audio-session': sessionId,
                'x-qorc-opus-fec': fec ? '1' : '0',
            },
        }),
};

export const nativeAudioPlayback = {
    start: (sessionId: string, deviceId: string | null) =>
        invoke<boolean>('audio_playback_start', { sessionId, deviceId }),
    stop: (sessionId: string) => invoke<boolean>('audio_playback_stop', { sessionId }),
    info: (sessionId: string) => invoke<NativeAudioPlaybackInfo>('audio_playback_info', { sessionId }),
};

export const nativeCamera = {
    devices: () => invoke<NativeCameraDevice[]>('camera_devices'),
    start: (
        sessionId: string,
        deviceId: string | null,
        width: number,
        height: number,
        frameRate: number,
    ) => invoke<boolean>('camera_capture_start', { sessionId, deviceId, width, height, frameRate }),
    setEnabled: (sessionId: string, enabled: boolean) =>
        invoke<boolean>('camera_capture_set_enabled', { sessionId, enabled }),
    pull: (sessionId: string, afterSequence: number) =>
        invoke<ArrayBuffer>('camera_capture_pull', { sessionId, afterSequence })
            .then(parseNativeCameraFrame),
    stop: (sessionId: string) => invoke<boolean>('camera_capture_stop', { sessionId }),
};

export const nativeScreen = {
    start: (sessionId: string) => invoke<boolean>('screen_capture_start', { sessionId }),
    pull: (sessionId: string, afterSequence: number) =>
        invoke<ArrayBuffer>('screen_capture_pull', { sessionId, afterSequence })
            .then(parseNativeCameraFrame),
    stop: (sessionId: string) => invoke<boolean>('screen_capture_stop', { sessionId }),
};

export const nativeMicrophone = {
    devices: () => invoke<NativeMicrophoneDevice[]>('microphone_devices'),
    outputDevices: () => invoke<NativeMicrophoneDevice[]>('audio_output_devices'),
    start: (sessionId: string, deviceId: string | null) =>
        invoke<boolean>('microphone_capture_start', { sessionId, deviceId }),
    setEnabled: (sessionId: string, enabled: boolean) =>
        invoke<boolean>('microphone_capture_set_enabled', { sessionId, enabled }),
    pull: (sessionId: string, afterSequence: number) =>
        invoke<ArrayBuffer>('microphone_capture_pull', { sessionId, afterSequence })
            .then(parseNativeMicrophoneFrame),
    stop: (sessionId: string) => invoke<boolean>('microphone_capture_stop', { sessionId }),
};

export const p2p = {
    connect: (connectionId: string, endpointUrl: string) =>
        invoke<{ success: boolean; already_connected?: boolean; connectionToken?: number; error?: string }>('p2p_connect', { connectionId, endpointUrl }),
    disconnect: (connectionId: string, connectionToken?: number) =>
        invoke<boolean>('p2p_disconnect', { connectionId, connectionToken }),
    rotateIdentity: () => invoke<string>('p2p_rotate_identity'),
    send: (
        connectionId: string,
        connectionToken: number,
        message: unknown,
        options?: {
            deadline?: number;
            priority?: 'normal' | 'realtime' | 'visual';
            audioEndpoint?: string;
            audioLaneRttCeiling?: number;
        }
    ) => {
        const body = message instanceof Uint8Array
            ? message
            : new TextEncoder().encode(serializeJsonForNative(message));
        return invoke<{ success: boolean; error?: string; audioLanes?: AudioLaneTelemetry }>('p2p_send', body, {
            headers: {
                'x-qorc-p2p-connection': connectionId,
                'x-qorc-p2p-token': String(connectionToken),
                'x-qorc-p2p-deadline': String(options?.deadline ?? 0),
                'x-qorc-p2p-audio-endpoint': options?.audioEndpoint ?? '',
                'x-qorc-p2p-audio-rtt-ceiling': String(options?.audioLaneRttCeiling ?? 0),
            },
        });
    },
    authenticateConnection: (connectionId: string, connectionToken: number) =>
        invoke<boolean>('p2p_authenticate_connection', { connectionId, connectionToken }),
    getLocalEndpoint: () => invoke<string | null>('p2p_local_endpoint'),
};

export const anonymousHttp = {
    fetch: async (
        body: Uint8Array,
        expectedServerUrl: string,
        options: { responseBytes: number; signal?: AbortSignal; onProgress?: (receivedBytes: number) => void },
    ) => {
        options.signal?.throwIfAborted();
        const android = isAndroidPlatform();
        const requestId = crypto.randomUUID();
        const controller = new AbortController();
        let active = true;
        let receivedBytes = 0;
        let deliveryTimer: ReturnType<typeof setTimeout> | undefined;
        const cancelNative = () => {
            void invoke('cancel_anonymous_api_fetch', { requestId }).catch((error) => {
                console.warn('[ANON-HTTP] Request cancellation failed', { error: String(error) });
            });
        };
        const abort = () => controller.abort(options.signal?.reason);
        let rejectAbort: () => void = () => {};
        const aborted = new Promise<never>((_resolve, reject) => {
            rejectAbort = () => reject(controller.signal.reason ?? new DOMException('Anonymous request cancelled', 'AbortError'));
            controller.signal.addEventListener('abort', rejectAbort, { once: true });
        });
        controller.signal.addEventListener('abort', cancelNative, { once: true });
        options.signal?.addEventListener('abort', abort, { once: true });
        const progress = options.onProgress || android ? new Channel<{ receivedBytes: number; totalBytes: number }>((value) => {
            if (!active || controller.signal.aborted || !value || value.totalBytes !== options.responseBytes ||
                !Number.isSafeInteger(value.receivedBytes) || value.receivedBytes < receivedBytes ||
                value.receivedBytes > options.responseBytes) return;
            receivedBytes = value.receivedBytes;
            if (android && receivedBytes === options.responseBytes && deliveryTimer === undefined) {
                deliveryTimer = setTimeout(() => controller.abort(new Error('Native anonymous response delivery timed out')), TAURI_BINDINGS_FETCH_TIMEOUT_MS);
            }
            options.onProgress?.(receivedBytes);
        }) : undefined;
        try {
            const headers = {
                [PROTOCOL_KEYS.EXPECTED_SERVER_HEADER]: expectedServerUrl,
                'x-qorc-anonymous-request-id': requestId,
                'x-qorc-anonymous-response-bytes': String(options.responseBytes),
                ...(progress ? { 'x-qorc-anonymous-progress': progress[SERIALIZE_TO_IPC_FN]() } : {}),
            };
            const response = android
                ? receiveCallbackBytes(onChunk => {
                    const channel = new Channel<ByteCallbackChunk>(onChunk);
                    return invoke<number>('anonymous_api_fetch_channel', body, {
                        headers: { ...headers, 'x-qorc-anonymous-response-channel': channel[SERIALIZE_TO_IPC_FN]() },
                    });
                }, options.responseBytes, true, controller.signal, ANONYMOUS_CALLBACK_MAX_CHUNK_BYTES)
                : invoke<ArrayBuffer>('anonymous_api_fetch', body, { headers });
            return await Promise.race([response, aborted]);
        } finally {
            active = false;
            clearTimeout(deliveryTimer);
            controller.signal.removeEventListener('abort', rejectAbort);
            controller.signal.removeEventListener('abort', cancelNative);
            options.signal?.removeEventListener('abort', abort);
        }
    },
    prewarm: () => invoke<boolean>('prewarm_anonymous_transport'),
};

export const notifications = {
    show: () => invoke<boolean>('notification_show'),
    setEnabled: (enabled: boolean) => invoke<boolean>('notification_set_enabled', { enabled }),
};

export const system = {
    getInstanceId: () => invoke<string>('get_instance_id'),
    openExternal: (url: string) => invoke<boolean>('open_external', { url }),
    requestMediaAccess: (kind: 'audio' | 'video' | 'audio-video' | 'camera' | 'microphone' | 'microphone-camera' | 'enumerate') =>
        invoke<boolean>('request_media_access', { kind }),
};

export const power = {
    start: () => invoke<boolean>('power_save_blocker_start'),
    stop: () => invoke<boolean>('power_save_blocker_stop'),
};

export const session = {
    getBackgroundState: () => invoke<{ active: boolean }>('session_get_background_state'),
    setBackgroundState: (active: boolean) => invoke<boolean>('session_set_background_state', { active }),
};

export const database = {
    // Compare-and-drop only the expected owners native DB and Signal state
    lock: (accountOwner: string) => invoke<boolean>('db_lock', { accountOwner }),
    setSecure: (store: string, key: string, value: Uint8Array) => invoke<boolean>('db_set_secure', {
        store,
        key,
        valueB64: Base64.arrayBufferToBase64(value),
    }),
    getSecure: (store: string, key: string) =>
        invoke<string | null>('db_get_secure', { store, key })
            .then(value => value ? Base64.base64ToUint8Array(value) : null),
    getSecureFile: async (store: string, key: string): Promise<Uint8Array | null> => {
        if (isAndroidPlatform()) return database.getSecure(store, key);
        const value = await invoke<ArrayBuffer>('db_get_secure', { store, key, binary: true });
        if (!(value instanceof ArrayBuffer)) throw new Error('Invalid native file response');
        return value.byteLength === 0 ? null : new Uint8Array(value);
    },
    hasSecure: (store: string, key: string, authenticate = false) =>
        invoke<boolean>('db_has_secure', { store, key, authenticate }),
    conversationRevision: (store: string) =>
        invoke<string>('db_get_secure', { store, key: 'revision', revisionOnly: true }),
    listSecureKeys: (store: string) => invoke<string[]>('db_list_secure_keys', { store }),
    scanSecureKeys: (prefix: string) => invoke<[string, string][]>('db_scan_secure_keys', { prefix }),
    mutateSecure: (
        writes: Array<{ store: string; key: string; value: Uint8Array }>,
        deletions: Array<{ store: string; key: string }>,
        nativeContent?: { delete?: string[]; evict?: string[] },
        conversationRevision?: string,
    ) => invoke<boolean | string>('db_mutate_secure', {
        conversationRevision,
        mutationJson: serializeJsonForNative({
            writes: writes.map(({ store, key, value }) => ({
                store,
                key,
                valueB64: Base64.arrayBufferToBase64(value),
            })),
            deletions,
            nativeContentDeletions: nativeContent?.delete,
            nativeContentEvictions: nativeContent?.evict,
        }),
    }),
    delete: (store: string, key: string) => invoke<boolean>('db_delete', { store, key }),
};
export const tray = {
    openBackgroundNoticeSettings: () => invoke<boolean>('open_background_notice_settings'),
    getCloseToTray: () => invoke<boolean>('get_close_to_tray'),
    setCloseToTray: (enabled: boolean) => invoke<boolean>('set_close_to_tray', { enabled }),
    incrementUnread: () => invoke<void>('tray_increment_unread'),
    clearUnread: () => invoke<void>('tray_clear_unread'),
};

export const events = {
    onWsMessage: (callback: (data: unknown) => void) => listen('ws-message', (e) => callback(e.payload)),
    onWsLifecycle: (callback: (data: unknown) => void) => listen('ws-lifecycle', (e) => callback(e.payload)),
    onWsBinary: async (callback: (data: ArrayBuffer) => void) => {
        let active = true;
        let consecutiveFailures = 0;
        void (async () => {
            while (active) {
                try {
                    const data = isAndroidPlatform()
                        ? await receiveCallbackBytes(onChunk => invoke<number>('ws_receive_binary_channel', {
                            onChunk: new Channel<ByteCallbackChunk>(onChunk),
                        }), 8 + WS_FIXED_MESSAGE_SIZE_BYTES)
                        : await invoke<ArrayBuffer>('ws_receive_binary');
                    consecutiveFailures = 0;
                    if (active && data.byteLength > 0) callback(data);
                } catch {
                    if (!active) return;
                    consecutiveFailures += 1;
                    if (consecutiveFailures >= 3) return;
                    await sleep(TAURI_BINDINGS_ON_WS_BINARY_DELAY_MS);
                }
            }
        })();
        return () => { active = false; };
    },
    onP2PMessage: async (callback: (data: unknown) => void) => {
        const subscriptionId = crypto.randomUUID();
        let active = true;
        let consecutiveFailures = 0;
        await invoke<boolean>('p2p_subscribe', { subscriptionId });
        void (async () => {
            while (active) {
                try {
                    const data = await invoke<ArrayBuffer>('p2p_receive', { subscriptionId });
                    consecutiveFailures = 0;
                    if (active && data.byteLength > 0) callback(data);
                } catch {
                    if (!active) return;
                    consecutiveFailures += 1;
                    if (consecutiveFailures >= 3) return;
                    await sleep(TAURI_BINDINGS_ON_P2_PMESSAGE_DELAY_MS);
                }
            }
        })();
        return () => {
            active = false;
            void invoke<boolean>('p2p_unsubscribe', { subscriptionId }).catch(() => { });
        };
    },
};

export async function requireNativeMediaAccess(
    kind: 'audio' | 'video' | 'audio-video' | 'camera' | 'microphone' | 'microphone-camera'
): Promise<void> {
    const granted = await system.requestMediaAccess(kind);
    if (!granted) {
        throw new DOMException('Native media access was denied', 'NotAllowedError');
    }
}
