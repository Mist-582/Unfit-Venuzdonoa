import React from "react";
import { motion } from "framer-motion";

interface Props {
  checked: boolean;
  onChange: () => void;
  label?: string;
}

export const AnimatedSwitch: React.FC<Props> = ({ checked, onChange, label }) => {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={(e) => {
        e.stopPropagation();
        onChange();
      }}
      className="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full p-0.5 transition-colors duration-200 focus:outline-none"
      style={{
        background: checked ? "var(--primary)" : "var(--surface-2)",
        border: `1px solid ${checked ? "var(--primary)" : "var(--border)"}`,
        boxShadow: checked ? `0 0 14px var(--glow)` : "none",
      }}
    >
      <motion.span
        layout
        transition={{ type: "spring", stiffness: 540, damping: 32 }}
        className="h-4.5 w-4.5 rounded-full bg-white shadow-md"
        style={{
          marginLeft: checked ? "auto" : "0px",
          marginRight: checked ? "0px" : "auto",
        }}
      />
    </button>
  );
};
