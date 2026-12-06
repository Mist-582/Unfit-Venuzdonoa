import React, { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import type { ThemeId } from "../types";

interface Props {
  active: boolean;
  scanning?: boolean;
  threatCount: number;
  theme: ThemeId;
  size?: number;
}

const THEME_PALETTES: Record<
  ThemeId,
  { primary: number; secondary: number; core: number; metal: number }
> = {
  venuzdonoa: {
    primary: 0xe11d48,
    secondary: 0x8b5cf6,
    core: 0xf43f5e,
    metal: 0x1e152c,
  },
  delzogade: {
    primary: 0xf59e0b,
    secondary: 0x38bdf8,
    core: 0xfbbf24,
    metal: 0x162238,
  },
  "cyber-sentinel": {
    primary: 0x00ff41,
    secondary: 0x06b6d4,
    core: 0x38ff6b,
    metal: 0x0d2115,
  },
  "arctic-minimal": {
    primary: 0x4338ca,
    secondary: 0x0284c7,
    core: 0x6366f1,
    metal: 0x334155,
  },
};

export const VenuzdonoaCore3D: React.FC<Props> = ({
  active,
  scanning = false,
  threatCount,
  theme,
  size = 220,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const pulseRef = useRef(0);
  const activeRef = useRef(active);
  const scanningRef = useRef(scanning);
  const threatRef = useRef(threatCount);
  const themeRef = useRef(theme);
  const [webglFailed, setWebglFailed] = useState(false);

  activeRef.current = active;
  scanningRef.current = scanning;
  threatRef.current = threatCount;
  themeRef.current = theme;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: "high-performance",
      });
    } catch {
      setWebglFailed(true);
      return;
    }

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    renderer.setPixelRatio(dpr);
    renderer.setSize(size, size);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.25;
    container.innerHTML = "";
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(36, 1, 0.1, 100);
    camera.position.set(0, 0.15, 6.2);

    const root = new THREE.Group();
    scene.add(root);

    // Lighting rig (PBR Obsidian + Specular Rim)
    const ambient = new THREE.AmbientLight(0xffffff, 0.55);
    scene.add(ambient);

    const keyLight = new THREE.PointLight(0xe11d48, 22, 18);
    keyLight.position.set(2.8, 2.6, 3.8);
    scene.add(keyLight);

    const rimLight = new THREE.PointLight(0x8b5cf6, 18, 18);
    rimLight.position.set(-3.2, -2.2, 2.8);
    scene.add(rimLight);

    const topSpot = new THREE.DirectionalLight(0xffffff, 1.35);
    topSpot.position.set(0.5, 4, 4);
    scene.add(topSpot);

    // 1. Sculpted Metallic Obsidian Core Crystal
    const crystalGeo = new THREE.OctahedronGeometry(0.92, 0);
    crystalGeo.scale(0.86, 1.28, 0.62);
    const crystalMat = new THREE.MeshStandardMaterial({
      color: 0x1a1326,
      metalness: 0.88,
      roughness: 0.16,
      emissive: 0xe11d48,
      emissiveIntensity: 0.35,
      flatShading: true,
    });
    const crystal = new THREE.Mesh(crystalGeo, crystalMat);
    root.add(crystal);

    // 2. Inner Glowing Wireframe Lattice
    const innerWireGeo = new THREE.OctahedronGeometry(0.98, 0);
    innerWireGeo.scale(0.88, 1.3, 0.64);
    const innerWireMat = new THREE.MeshBasicMaterial({
      color: 0xf43f5e,
      wireframe: true,
      transparent: true,
      opacity: 0.55,
    });
    const innerWire = new THREE.Mesh(innerWireGeo, innerWireMat);
    root.add(innerWire);

    // 3. Holographic Geodesic Energy Shield Shell
    const shellGeo = new THREE.IcosahedronGeometry(1.42, 1);
    const shellMat = new THREE.MeshBasicMaterial({
      color: 0x8b5cf6,
      wireframe: true,
      transparent: true,
      opacity: 0.16,
    });
    const shell = new THREE.Mesh(shellGeo, shellMat);
    root.add(shell);

    // 4. Three Tilted 3D Gyroscopic Arcane Rings
    const ring1Geo = new THREE.TorusGeometry(1.75, 0.032, 14, 96);
    const ring1Mat = new THREE.MeshStandardMaterial({
      color: 0xe11d48,
      emissive: 0xe11d48,
      emissiveIntensity: 0.65,
      metalness: 0.75,
      roughness: 0.22,
    });
    const ring1 = new THREE.Mesh(ring1Geo, ring1Mat);
    ring1.rotation.x = Math.PI * 0.28;
    root.add(ring1);

    const ring2Geo = new THREE.TorusGeometry(2.02, 0.022, 12, 96);
    const ring2Mat = new THREE.MeshStandardMaterial({
      color: 0x8b5cf6,
      emissive: 0x8b5cf6,
      emissiveIntensity: 0.6,
      metalness: 0.8,
      roughness: 0.2,
    });
    const ring2 = new THREE.Mesh(ring2Geo, ring2Mat);
    ring2.rotation.y = Math.PI * 0.34;
    ring2.rotation.x = -Math.PI * 0.22;
    root.add(ring2);

    const ring3Geo = new THREE.TorusGeometry(2.26, 0.015, 10, 84);
    const ring3Mat = new THREE.MeshBasicMaterial({
      color: 0xf43f5e,
      transparent: true,
      opacity: 0.42,
    });
    const ring3 = new THREE.Mesh(ring3Geo, ring3Mat);
    ring3.rotation.x = Math.PI * 0.45;
    ring3.rotation.y = -Math.PI * 0.18;
    root.add(ring3);

    // 5. Kinetic Click Shockwave Ring
    const waveGeo = new THREE.TorusGeometry(1.1, 0.025, 10, 64);
    const waveMat = new THREE.MeshBasicMaterial({
      color: 0xffffff,
      transparent: true,
      opacity: 0,
    });
    const shockwave = new THREE.Mesh(waveGeo, waveMat);
    root.add(shockwave);

    // 6. Orbiting 3D Arcane Particles
    const particleCount = 90;
    const positions = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
      const r = 1.65 + Math.random() * 1.15;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      positions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      positions[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
      positions[i * 3 + 2] = r * Math.cos(phi);
    }
    const pGeo = new THREE.BufferGeometry();
    pGeo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    const pMat = new THREE.PointsMaterial({
      color: 0xf43f5e,
      size: 0.055,
      transparent: true,
      opacity: 0.8,
      blending: THREE.AdditiveBlending,
    });
    const particles = new THREE.Points(pGeo, pMat);
    root.add(particles);

    // Pointer tilt tracking
    let targetTiltX = 0;
    let targetTiltY = 0;
    const onMove = (e: MouseEvent) => {
      const rect = container.getBoundingClientRect();
      const nx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      const ny = ((e.clientY - rect.top) / rect.height) * 2 - 1;
      targetTiltY = nx * 0.42;
      targetTiltX = ny * 0.34;
    };
    const onLeave = () => {
      targetTiltX = 0;
      targetTiltY = 0;
    };
    container.addEventListener("mousemove", onMove);
    container.addEventListener("mouseleave", onLeave);

    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let rafId = 0;
    const clock = new THREE.Clock();

    const animate = () => {
      rafId = requestAnimationFrame(animate);
      if (document.hidden) return;

      const dt = Math.min(clock.getDelta(), 0.05);
      const t = clock.elapsedTime;

      const pal = THEME_PALETTES[themeRef.current];
      const alertMode = threatRef.current > 0;
      const primaryHex = alertMode ? 0xef4444 : pal.primary;
      const secondaryHex = alertMode ? 0xf59e0b : pal.secondary;

      crystalMat.color.setHex(pal.metal);
      crystalMat.emissive.setHex(primaryHex);
      innerWireMat.color.setHex(alertMode ? 0xf87171 : pal.core);
      shellMat.color.setHex(secondaryHex);
      ring1Mat.color.setHex(primaryHex);
      ring1Mat.emissive.setHex(primaryHex);
      ring2Mat.color.setHex(secondaryHex);
      ring2Mat.emissive.setHex(secondaryHex);
      ring3Mat.color.setHex(primaryHex);
      pMat.color.setHex(alertMode ? 0xfca5a5 : pal.core);
      keyLight.color.setHex(primaryHex);
      rimLight.color.setHex(secondaryHex);

      const speedMult = reducedMotion
        ? 0.08
        : scanningRef.current
        ? 2.8
        : activeRef.current
        ? 1.0
        : 0.42;

      // Kinetic pulse decay
      if (pulseRef.current > 0.01) {
        pulseRef.current *= 0.92;
        const p = 1.0 - pulseRef.current;
        shockwave.scale.setScalar(1.0 + p * 1.9);
        waveMat.opacity = pulseRef.current * 0.85;
        waveMat.color.setHex(primaryHex);
      } else {
        pulseRef.current = 0;
        waveMat.opacity = 0;
      }

      crystal.rotation.y += dt * 0.75 * speedMult + pulseRef.current * 0.14;
      crystal.position.y = Math.sin(t * 1.8) * 0.08;
      innerWire.rotation.copy(crystal.rotation);
      innerWire.position.copy(crystal.position);

      shell.rotation.y -= dt * 0.32 * speedMult;
      shell.rotation.x += dt * 0.18 * speedMult;
      const breath = 1.0 + Math.sin(t * 2.4) * 0.035 + pulseRef.current * 0.12;
      shell.scale.setScalar(breath);

      ring1.rotation.z += dt * 0.95 * speedMult;
      ring1.rotation.y += dt * 0.25 * speedMult;
      ring2.rotation.z -= dt * 0.72 * speedMult;
      ring2.rotation.x += dt * 0.2 * speedMult;
      ring3.rotation.z += dt * 0.48 * speedMult;

      particles.rotation.y += dt * 0.28 * speedMult;
      particles.rotation.x = Math.sin(t * 0.5) * 0.15;

      // Smooth pointer parallax inertia
      root.rotation.x += (targetTiltX - root.rotation.x) * 0.08;
      root.rotation.y += (targetTiltY - root.rotation.y) * 0.08;

      renderer.render(scene, camera);
    };

    animate();

    return () => {
      cancelAnimationFrame(rafId);
      container.removeEventListener("mousemove", onMove);
      container.removeEventListener("mouseleave", onLeave);
      crystalGeo.dispose();
      crystalMat.dispose();
      innerWireGeo.dispose();
      innerWireMat.dispose();
      shellGeo.dispose();
      shellMat.dispose();
      ring1Geo.dispose();
      ring1Mat.dispose();
      ring2Geo.dispose();
      ring2Mat.dispose();
      ring3Geo.dispose();
      ring3Mat.dispose();
      waveGeo.dispose();
      waveMat.dispose();
      pGeo.dispose();
      pMat.dispose();
      renderer.dispose();
    };
  }, [size]);

  const triggerPulse = () => {
    pulseRef.current = 1.0;
  };

  if (webglFailed) {
    return (
      <div
        onClick={triggerPulse}
        className="flex items-center justify-center cursor-pointer"
        style={{ width: size, height: size }}
      >
        <img
          src="/icons/logo-256.png"
          alt="Unfit Venuzdonoa Core"
          className="w-40 h-40 rounded-3xl shadow-2xl"
        />
      </div>
    );
  }

  return (
    <div className="relative flex flex-col items-center justify-center select-none">
      <div
        className="absolute inset-4 rounded-full blur-3xl opacity-35 pointer-events-none"
        style={{
          background: threatCount > 0 ? "var(--danger)" : "var(--primary)",
        }}
      />
      <div
        ref={containerRef}
        onClick={triggerPulse}
        title="Нажмите на 3D-ядро для энергетического импульса"
        className="relative z-10 cursor-pointer transition-transform active:scale-95"
        style={{ width: size, height: size }}
      />
    </div>
  );
};
