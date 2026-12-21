/** Brand wordmark: lowercase "keyward" + key glyph.
 *
 * Rendered as text rather than an image so it inherits the theme colour and
 * stays crisp at any size. The standalone asset for non-app surfaces (README,
 * extension popup) lives in `public/wordmark.svg`.
 */
export function KeyGlyph({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 26 24" fill="none" className={className} aria-hidden="true">
      <circle cx="7" cy="12" r="4.6" stroke="currentColor" strokeWidth="2.6" />
      <path
        d="M11.6 12h12.2"
        stroke="currentColor"
        strokeWidth="2.6"
        strokeLinecap="round"
      />
      <path
        d="M18.4 12v3.8M22.6 12v2.9"
        stroke="currentColor"
        strokeWidth="2.6"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function Wordmark({ className = "" }: { className?: string }) {
  return (
    <span className={`inline-flex items-baseline gap-[0.3em] ${className}`}>
      <span className="font-bold lowercase leading-none tracking-[-0.03em]">keyward</span>
      <KeyGlyph className="h-[0.62em] w-[0.67em] shrink-0 self-center text-accent-500" />
    </span>
  );
}
