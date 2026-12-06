import React from "react";

interface Props {
  active: boolean;
  threatCount: number;
  size?: number;
}

export const VenuzdonoaCrest: React.FC<Props> = ({
  active,
  threatCount,
  size = 156,
}) => {
  const strokeMain = threatCount > 0 ? "var(--danger)" : "var(--primary)";
  const strokeAccent = threatCount > 0 ? "var(--warning)" : "var(--secondary)";

  return (
    <div
      className="relative flex items-center justify-center select-none"
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      <div
        className="absolute inset-3 rounded-full blur-2xl opacity-45"
        style={{ background: strokeMain }}
      />
      <svg
        viewBox="0 0 200 200"
        width={size}
        height={size}
        className="relative z-10"
      >
        <g className={active ? "magic-ring-cw origin-center" : ""}>
          <circle
            cx="100"
            cy="100"
            r="90"
            fill="none"
            stroke={strokeMain}
            strokeWidth="2"
            strokeDasharray="10 6 2 6"
            opacity="0.9"
          />
          <polygon
            points="100,18 171,141 29,141"
            fill="none"
            stroke={strokeMain}
            strokeWidth="1.8"
            opacity="0.8"
          />
          <polygon
            points="100,182 171,59 29,59"
            fill="none"
            stroke={strokeAccent}
            strokeWidth="1.8"
            opacity="0.8"
          />
        </g>

        <g className={active ? "magic-ring-ccw origin-center" : ""}>
          <circle
            cx="100"
            cy="100"
            r="62"
            fill="none"
            stroke={strokeAccent}
            strokeWidth="1.6"
            strokeDasharray="4 5"
            opacity="0.85"
          />
          <rect
            x="64"
            y="64"
            width="72"
            height="72"
            transform="rotate(45 100 100)"
            fill="none"
            stroke={strokeMain}
            strokeWidth="1.5"
            opacity="0.7"
          />
        </g>

        <circle
          cx="100"
          cy="100"
          r="28"
          fill="var(--surface)"
          stroke={strokeMain}
          strokeWidth="2.4"
        />
        <path
          d="M100 81 L115 90 L115 104 C115 113 108 119 100 123 C92 119 85 113 85 104 L85 90 Z"
          fill={strokeMain}
          opacity="0.9"
        />
        <circle cx="100" cy="101" r="4.5" fill="var(--text)" />
      </svg>
    </div>
  );
};
