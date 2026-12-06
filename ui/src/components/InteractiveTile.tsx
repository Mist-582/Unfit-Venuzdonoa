import React, { useRef, useState } from "react";
import { motion } from "framer-motion";

interface Props {
  children: React.ReactNode;
  className?: string;
  onClick?: () => void;
  activeHighlight?: boolean;
}

export const InteractiveTile: React.FC<Props> = ({
  children,
  className = "",
  onClick,
  activeHighlight = false,
}) => {
  const ref = useRef<HTMLDivElement>(null);
  const [coords, setCoords] = useState({ x: 50, y: 50 });
  const [hovered, setHovered] = useState(false);

  const handleMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const el = ref.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    setCoords({
      x: ((e.clientX - rect.left) / rect.width) * 100,
      y: ((e.clientY - rect.top) / rect.height) * 100,
    });
  };

  return (
    <motion.div
      ref={ref}
      onMouseMove={handleMove}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      onClick={onClick}
      whileHover={{ y: -3, transition: { type: "spring", stiffness: 420, damping: 28 } }}
      whileTap={{ scale: 0.982, transition: { type: "spring", stiffness: 550, damping: 32 } }}
      className={`card-panel relative overflow-hidden transition-colors duration-200 ${
        onClick ? "cursor-pointer" : ""
      } ${className}`}
      style={{
        borderColor: hovered || activeHighlight ? "var(--border-strong)" : "var(--border)",
        boxShadow:
          hovered || activeHighlight
            ? `0 16px 36px -14px var(--glow), inset 0 1px 0 rgba(255,255,255,0.12)`
            : undefined,
      }}
    >
      <div
        className="pointer-events-none absolute inset-0 transition-opacity duration-300"
        style={{
          opacity: hovered ? 1 : 0,
          background: `radial-gradient(240px circle at ${coords.x}% ${coords.y}%, var(--spotlight), transparent 72%)`,
        }}
      />
      <div className="relative z-10 h-full">{children}</div>
    </motion.div>
  );
};
