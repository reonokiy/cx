import type { SVGProps } from "react"
import { cn } from "cn"

export function BrandLogo({ className, ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      className={cn("size-6 shrink-0 text-foreground", className)}
      {...props}
    >
      <path
        d="M 40.63 14.19 A 21 21 0 1 0 40.63 49.81"
        stroke="currentColor"
        strokeWidth="4.6"
        strokeLinecap="butt"
      />
      <path
        d="M 44.2 21.8 L 54.4 32.0 L 44.2 42.2"
        stroke="currentColor"
        strokeWidth="4.6"
        strokeLinecap="butt"
        strokeLinejoin="miter"
      />
      <circle
        cx="29.5"
        cy="32.0"
        r="4.4"
        className="fill-[#c84e21] dark:fill-[#dc6133]"
      />
    </svg>
  )
}
