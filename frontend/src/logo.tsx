/** A hex nut with a keyhole: a guarded part. */
export function Mark({ className = 'size-9' }: { className?: string }) {
  return (
    <svg viewBox="0 0 40 40" className={className} aria-hidden="true">
      <path d="M20 1.5 36 10.75v18.5L20 38.5 4 29.25v-18.5Z" fill="#ffb224" />
      <path d="M20 11a6 6 0 0 1 3 11.2l1.6 7.3h-9.2l1.6-7.3A6 6 0 0 1 20 11Z" fill="#0e1534" />
    </svg>
  );
}
