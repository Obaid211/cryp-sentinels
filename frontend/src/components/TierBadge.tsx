const TIER_STYLE: Record<string, string> = {
  P0: 'border-severity-critical text-severity-critical bg-white',
  P1: 'border-severity-high text-severity-high bg-white',
  P2: 'border-severity-medium text-severity-medium bg-white',
  P3: 'border-severity-low text-severity-low bg-white',
};

export function TierBadge({ tier }: { tier: string }) {
  const style = TIER_STYLE[tier] ?? 'border-[#e5e5e5] text-secondary bg-white';
  return (
    <span className={`inline-block border px-2 py-0.5 font-bold text-[11px] ${style}`}>{tier}</span>
  );
}
