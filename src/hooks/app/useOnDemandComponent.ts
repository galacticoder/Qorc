import { useEffect, useState } from 'react';

export function useOnDemandComponent<T>(load: () => Promise<T>, enabled: boolean): T | null {
  const [component, setComponent] = useState<T | null>(null);

  useEffect(() => {
    if (!enabled || component) return;
    let cancelled = false;

    void load()
      .then((loaded) => {
        if (!cancelled) setComponent(() => loaded);
      })
      .catch(() => { });
    return () => { cancelled = true; };
  }, [enabled, component, load]);

  return component;
}
