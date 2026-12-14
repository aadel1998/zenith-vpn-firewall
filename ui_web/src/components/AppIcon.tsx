import React, { useEffect, useState } from 'react';
import { AppWindow } from 'lucide-react';
import { bridge } from '../lib/bridge';

interface Props {
  exePath?: string;
  size?: number;
  className?: string;
}

export const AppIcon: React.FC<Props> = ({ exePath, size = 28, className = '' }) => {
  const [src, setSrc] = useState<string>('');

  useEffect(() => {
    let active = true;
    if (!exePath || !bridge.isWebView()) {
      setSrc('');
      return;
    }
    bridge.getAppIcon(exePath).then((uri) => {
      if (active) setSrc(uri);
    });
    return () => {
      active = false;
    };
  }, [exePath]);

  if (src) {
    return (
      <img
        src={src}
        alt=""
        width={size}
        height={size}
        className={`rounded-md object-contain shrink-0 bg-slate-900/60 p-0.5 border border-slate-800 ${className}`}
      />
    );
  }

  return (
    <div
      style={{ width: size, height: size }}
      className={`rounded-md flex items-center justify-center bg-slate-800/80 border border-slate-700/60 text-cyan-400 shrink-0 ${className}`}
    >
      <AppWindow className="w-4 h-4" />
    </div>
  );
};
