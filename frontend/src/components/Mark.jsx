/** The letter A cut by a pane of glass: the middle slice is read, and shifted, on its way through. */
export default function Mark({ size = 30 }) {
  return (
    <svg className="mark" width={size} height={size} viewBox="9 7 34 34" aria-hidden="true">
      <path d="M22.4 8h5.2l3.6 9.6H18.8z" fill="currentColor" />
      <path className="slice" d="M16.9 22.6h16.2l1.7 4.6H15.2z" />
      <path d="M13.3 32.2h7.2L17.6 40h-7.2zM27.5 32.2h7.2L37.6 40h-7.2z" fill="currentColor" />
    </svg>
  )
}
