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
    metal: 0x1a1226,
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
    renderer.toneMappingExposure = 1.28;
    container.innerHTML = "";
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(35, 1, 0.1, 100);
    // Centered at Y=0 and pulled back so all 3 tilted rings never clip the canvas border
    camera.position.set(0, 0, 7.6);

    const root = new THREE.Group();
    scene.add(root);

    // Lighting rig
    const ambient = new THREE.AmbientLight(0xffffff, 0.6);
    scene.add(ambient);

    const keyLight = new THREE.PointLight(0xe11d48, 24, 20);
    keyLight.position.set(2.8, 2.6, 4.2);
    scene.add(keyLight);

    const rimLight = new THREE.PointLight(0x8b5cf6, 20, 20);
    rimLight.position.set(-3.2, -2.2, 3.2);
    scene.add(rimLight);

    const topSpot = new THREE.DirectionalLight(0xffffff, 1.4);
    topSpot.position.set(0.5, 4, 4);
    scene.add(topSpot);

    // 1. Venuzdonoa Sword-Crystal Core Group
    const swordGroup = new THREE.Group();
    root.add(swordGroup);

    const bladeGeo = new THREE.OctahedronGeometry(0.76, 0);
    bladeGeo.scale(0.42, 1.48, 0.24);
    const bladeMat = new THREE.MeshStandardMaterial({
      color: 0x1a1226,
      metalness: 0.9,
      roughness: 0.15,
      emissive: 0xe11d48,
      emissiveIntensity: 0.42,
      flatShading: true,
    });
    const bladeMesh = new THREE.Mesh(bladeGeo, bladeMat);
    swordGroup.add(bladeMesh);

    const wireGeo = new THREE.OctahedronGeometry(0.8, 0);
    wireGeo.scale(0.44, 1.52, 0.26);
    const wireMat = new THREE.MeshBasicMaterial({
      color: 0xf43f5e,
      wireframe: true,
      transparent: true,
      opacity: 0.65,
    });
    const wireMesh = new THREE.Mesh(wireGeo, wireMat);
    swordGroup.add(wireMesh);

    // Metallic Crossguard
    const guardGeo = new THREE.OctahedronGeometry(0.48, 0);
    guardGeo.scale(1.45, 0.24, 0.35);
    const guardMat = new THREE.MeshStandardMaterial({
      color: 0x2a1f3d,
      metalness: 0.92,
      roughness: 0.18,
      emissive: 0x8b5cf6,
      emissiveIntensity: 0.35,
      flatShading: true,
    });
    const guardMesh = new THREE.Mesh(guardGeo, guardMat);
    guardMesh.position.y = -0.36;
    swordGroup.add(guardMesh);

    // 2. Geodesic Barrier Sphere
    const shellGeo = new THREE.IcosahedronGeometry(1.16, 1);
    const shellMat = new THREE.MeshBasicMaterial({
      color: 0x8b5cf6,
      wireframe: true,
      transparent: true,
      opacity: 0.16,
    });
    const shell = new THREE.Mesh(shellGeo, shellMat);
    root.add(shell);

    // 3. Three Gyroscopic Rings (sized cleanly inside 7.6 camera frustum)
    const ring1Geo = new THREE.TorusGeometry(1.4, 0.028, 14, 96);
    const ring1Mat = new THREE.MeshStandardMaterial({
      color: 0xe11d48,
      emissive: 0xe11d48,
      emissiveIntensity: 0.7,
      metalness: 0.78,
      roughness: 0.2,
    });
    const ring1 = new THREE.Mesh(ring1Geo, ring1Mat);
    ring1.rotation.x = Math.PI * 0.28;
    root.add(ring1);

    const ring2Geo = new THREE.TorusGeometry(1.64, 0.024, 14, 96);
    const ring2Mat = new THREE.MeshStandardMaterial({
      color: 0x8b5cf6,
      emissive: 0x8b5cf6,
      emissiveIntensity: 0.65,
      metalness: 0.82,
      roughness: 0.18,
    });
    const ring2 = new THREE.Mesh(ring2Geo, ring2Mat);
    ring2.rotation.y = Math.PI * 0.34;
    ring2.rotation.x = -Math.PI * 0.22;
    root.add(ring2);

    const ring3Geo = new THREE.TorusGeometry(1.86, 0.015, 10, 88);
    const ring3Mat = new THREE.MeshBasicMaterial({
      color: 0xf43f5e,
      transparent: true,
      opacity: 0.45,
    });
    const ring3 = new THREE.Mesh(ring3Geo, ring3Mat);
    ring3.rotation.x = Math.PI * 0.44;
    ring3.rotation.y = -Math.PI * 0.18;
    root.add(ring3);

    // 4. Click Shockwave Ring
    const waveGeo = new THREE.TorusGeometry(0.92, 0.024, 10, 64);
    const waveMat = new THREE.MeshBasicMaterial({
      color: 0xffffff,
      transparent: true,
      opacity: 0,
    });
    const shockwave = new THREE.Mesh(waveGeo, waveMat);
    root.add(shockwave);

    // 5. Orbiting Arcane Particles
    const particleCount = 90;
    const positions = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
      const r = 1.25 + Math.random() * 0.68;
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
      size: 0.052,
      transparent: true,
      opacity: 0.85,
      blending: THREE.AdditiveBlending,
    });
    const particles = new THREE.Points(pGeo, pMat);
    root.add(particles);

    let targetTiltX = 0;
    let targetTiltY = 0;
    const onMove = (e: MouseEvent) => {
      const rect = container.getBoundingClientRect();
      const nx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      const ny = ((e.clientY - rect.top) / rect.height) * 2 - 1;
      targetTiltY = nx * 0.36;
      targetTiltX = ny * 0.3;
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

      bladeMat.color.setHex(pal.metal);
      bladeMat.emissive.setHex(primaryHex);
      wireMat.color.setHex(alertMode ? 0xf87171 : pal.core);
      guardMat.emissive.setHex(secondaryHex);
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
        : 0.45;

      if (pulseRef.current > 0.01) {
        pulseRef.current *= 0.92;
        const p = 1.0 - pulseRef.current;
        shockwave.scale.setScalar(1.0 + p * 1.15);
        waveMat.opacity = pulseRef.current * 0.85;
        waveMat.color.setHex(primaryHex);
      } else {
        pulseRef.current = 0;
        waveMat.opacity = 0;
      }

      swordGroup.rotation.y += dt * 0.85 * speedMult + pulseRef.current * 0.14;
      swordGroup.position.y = Math.sin(t * 1.8) * 0.06;

      shell.rotation.y -= dt * 0.32 * speedMult;
      shell.rotation.x += dt * 0.18 * speedMult;
      const breath = 1.0 + Math.sin(t * 2.4) * 0.03 + pulseRef.current * 0.1;
      shell.scale.setScalar(breath);

      ring1.rotation.z += dt * 0.95 * speedMult;
      ring1.rotation.y += dt * 0.25 * speedMult;
      ring2.rotation.z -= dt * 0.72 * speedMult;
      ring2.rotation.x += dt * 0.2 * speedMult;
      ring3.rotation.z += dt * 0.48 * speedMult;

      particles.rotation.y += dt * 0.28 * speedMult;
      particles.rotation.x = Math.sin(t * 0.5) * 0.14;

      root.rotation.x += (targetTiltX - root.rotation.x) * 0.08;
      root.rotation.y += (targetTiltY - root.rotation.y) * 0.08;

      renderer.render(scene, camera);
    };

    animate();

    return () => {
      cancelAnimationFrame(rafId);
      container.removeEventListener("mousemove", onMove);
      container.removeEventListener("mouseleave", onLeave);
      bladeGeo.dispose();
      bladeMat.dispose();
      wireGeo.dispose();
      wireMat.dispose();
      guardGeo.dispose();
      guardMat.dispose();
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
        title="Нажмите на 3D-меч Венозднора для энергетического импульса"
        className="relative z-10 cursor-pointer transition-transform active:scale-95"
        style={{ width: size, height: size }}
      />
    </div>
  );
};
