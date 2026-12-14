import React from 'react';
import { Globe, Radio, Server, Shield, Smartphone, Wifi } from 'lucide-react';
import type { AdapterCategory } from '../lib/types';

interface Props {
  vendorTag: string;
  category: AdapterCategory;
  isUp?: boolean;
  size?: 'sm' | 'md';
}

interface VendorStyle {
  bg: string;
  fg: string;
  border: string;
  glyph: React.ReactNode;
}

function getVendorStyle(vendorTag: string, category: AdapterCategory): VendorStyle {
  const tag = vendorTag.toLowerCase();

  if (tag === 'expressvpn') {
    return {
      bg: 'bg-rose-500/15',
      fg: 'text-rose-400',
      border: 'border-rose-500/35',
      glyph: (
        <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth="2.1">
          <path d="M12 3l8 3.5v5.5c0 4.9-3.4 9.1-8 10.5C7.4 21.1 4 16.9 4 12V6.5L12 3z" />
          <path d="M9 12h6M10.5 8.5h4.5M10.5 15.5h4.5" strokeLinecap="round" />
        </svg>
      ),
    };
  }

  if (tag === 'windscribe') {
    return {
      bg: 'bg-sky-500/15',
      fg: 'text-sky-400',
      border: 'border-sky-500/35',
      glyph: (
        <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth="2.1">
          <path d="M4 7l3.5 10L12 9l4.5 8L20 7" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ),
    };
  }

  if (tag === 'hideme') {
    return {
      bg: 'bg-blue-500/15',
      fg: 'text-blue-400',
      border: 'border-blue-500/35',
      glyph: (
        <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6z" />
          <circle cx="12" cy="12" r="2.5" />
        </svg>
      ),
    };
  }

  if (tag === 'hotspot_shield') {
    return {
      bg: 'bg-indigo-500/15',
      fg: 'text-indigo-400',
      border: 'border-indigo-500/35',
      glyph: (
        <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M12 3l7 3v5c0 4.6-3 8.6-7 10-4-1.4-7-5.4-7-10V6l7-3z" />
          <path d="M9 12a3 3 0 016 0" strokeLinecap="round" />
          <circle cx="12" cy="14" r="1" fill="currentColor" />
        </svg>
      ),
    };
  }

  if (tag === 'tailscale') {
    return {
      bg: 'bg-slate-400/15',
      fg: 'text-slate-200',
      border: 'border-slate-500/40',
      glyph: (
        <svg viewBox="0 0 24 24" className="w-4 h-4" fill="currentColor">
          <circle cx="6" cy="6" r="1.7" opacity="0.4" />
          <circle cx="12" cy="6" r="1.7" opacity="0.4" />
          <circle cx="18" cy="6" r="1.7" opacity="0.4" />
          <circle cx="6" cy="12" r="1.8" />
          <circle cx="12" cy="12" r="1.8" />
          <circle cx="18" cy="12" r="1.8" />
          <circle cx="6" cy="18" r="1.7" opacity="0.4" />
          <circle cx="12" cy="18" r="1.8" />
          <circle cx="18" cy="18" r="1.7" opacity="0.4" />
        </svg>
      ),
    };
  }

  if (tag === 'wireguard' || tag === 'wiresock' || tag === 'amneziawg') {
    return {
      bg: 'bg-pink-500/15',
      fg: 'text-pink-400',
      border: 'border-pink-500/35',
      glyph: <Radio className="w-4 h-4" />,
    };
  }

  if (tag === 'openvpn') {
    return {
      bg: 'bg-orange-500/15',
      fg: 'text-orange-400',
      border: 'border-orange-500/35',
      glyph: <Shield className="w-4 h-4" />,
    };
  }

  if (category === 'HOTSPOT_TETHER') {
    return {
      bg: 'bg-amber-500/15',
      fg: 'text-amber-400',
      border: 'border-amber-500/35',
      glyph: <Smartphone className="w-4 h-4" />,
    };
  }

  if (category === 'PHYSICAL_WAN') {
    return {
      bg: 'bg-emerald-500/15',
      fg: 'text-emerald-400',
      border: 'border-emerald-500/35',
      glyph: tag === 'wifi' ? <Wifi className="w-4 h-4" /> : <Server className="w-4 h-4" />,
    };
  }

  if (category === 'VPN_RAS' || category === 'VPN_COMMERCIAL' || category === 'VPN_TUNNEL') {
    return {
      bg: 'bg-cyan-500/15',
      fg: 'text-cyan-400',
      border: 'border-cyan-500/35',
      glyph: <Globe className="w-4 h-4" />,
    };
  }

  return {
    bg: 'bg-slate-800',
    fg: 'text-slate-400',
    border: 'border-slate-700',
    glyph: <Server className="w-4 h-4" />,
  };
}

export const VendorIcon: React.FC<Props> = ({ vendorTag, category, isUp = false, size = 'md' }) => {
  const st = getVendorStyle(vendorTag, category);
  const dim = size === 'sm' ? 'w-7 h-7 rounded-lg' : 'w-9 h-9 rounded-xl';

  return (
    <div className="relative shrink-0">
      <div className={`${dim} ${st.bg} ${st.fg} border ${st.border} flex items-center justify-center`}>
        {st.glyph}
      </div>
      <span
        className={`absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full border-2 border-[#0d1424] ${
          isUp ? 'bg-emerald-400' : 'bg-slate-600'
        }`}
      />
    </div>
  );
};
