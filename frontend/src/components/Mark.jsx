/** A folded letter A that is also an upturned shield. The bead it shelters is the agent,
    and it takes the colour of the last verdict. */
export default function Mark({ size = 38 }) {
  return (
    <svg className="mark" width={size} height={size} viewBox="3 3 42 42" aria-hidden="true">
      <defs>
        <linearGradient id="mk-back" x1="25" y1="9" x2="41" y2="42" gradientUnits="userSpaceOnUse"><stop className="b0" /><stop className="b1" offset=".38" /><stop className="b2" offset="1" /></linearGradient>
        <linearGradient id="mk-front" x1="28" y1="6" x2="8" y2="42" gradientUnits="userSpaceOnUse"><stop className="f0" /><stop className="f1" offset="1" /></linearGradient>
        <radialGradient id="mk-shine" cx=".34" cy=".28" r=".75"><stop stopColor="#fff" stopOpacity=".95" /><stop offset=".42" stopColor="#fff" stopOpacity=".12" /><stop offset="1" stopColor="#000" stopOpacity=".28" /></radialGradient>
      </defs>
      <path className="back" d="M24 9C32.2 14.800 37.400 25.500 39.400 39.800" />
      <path className="front" d="M24.600 8.700C16 14.500 10.600 25.500 8.600 39.800" />
      <g className="bead"><circle cx="24" cy="34.600" r="5.700" /><circle cx="24" cy="34.600" r="5.700" fill="url(#mk-shine)" /></g>
    </svg>
  )
}
