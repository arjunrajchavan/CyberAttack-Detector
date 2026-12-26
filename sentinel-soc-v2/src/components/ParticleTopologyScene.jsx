import { useEffect, useRef } from 'react';
import * as THREE from 'three';

const FIELD_OF_VIEW = 40;
const CAMERA_DISTANCE = 22;
const NODE_REVEAL_DURATION = 1.8;
const NODE_REVEAL_FADE_DURATION = 0.2;
const FORMATION_DELAY = NODE_REVEAL_DURATION + NODE_REVEAL_FADE_DURATION + 0.25;
const CONNECTION_INTERVAL = 0.07;
const CONNECTION_FADE_DURATION = 0.38;
const POST_FORMATION_PAUSE = 0.85;
const GLASS_RECREATION_INTERVAL = 15;
const GLASS_RESET_FADE_DURATION = 0.45;
const GLASS_CONNECTION_FORMATION_WINDOW = 8.5;
const TOPOLOGY_SCALE = 1.18;
const TOPOLOGY_SPACING = 1.06;
const RIPPLE_SEGMENTS = 12;
const DATA_SURGE_INTERVAL = 2;
const IMPACT_DURATION = 0.56;
const PULSE_TRAIL_COUNT = 5;
const SURGE_FOLLOWER_COUNT = 2;
const PULSE_VERTICES_PER_CONNECTION = 1 + PULSE_TRAIL_COUNT + SURGE_FOLLOWER_COUNT;
const COLORS = {
  deepBlue: new THREE.Color('#102b59'),
  primaryBlue: new THREE.Color('#246bce'),
  iceBlue: new THREE.Color('#69b8ff'),
  neutral: new THREE.Color('#080b12'),
  pulseCore: new THREE.Color('#ffd08a'),
  pulseMain: new THREE.Color('#ff843d'),
  pulseTrail: new THREE.Color('#ff542f'),
  outerWarmth: new THREE.Color('#d94335'),
};

function hash(value) {
  const result = Math.sin(value * 127.1 + 311.7) * 43758.5453;
  return result - Math.floor(result);
}

function normal(seed) {
  const radius = Math.sqrt(-2 * Math.log(Math.max(hash(seed), 0.00001)));
  return radius * Math.cos(Math.PI * 2 * hash(seed + 1));
}

function writePulseVertex(
  positions,
  colors,
  index,
  x,
  y,
  z,
  intensity,
  color = COLORS.iceBlue,
  glowColors,
  glowIntensity = 0,
  glowColor = COLORS.outerWarmth,
) {
  const offset = index * 3;
  positions[offset] = x;
  positions[offset + 1] = y;
  positions[offset + 2] = z;
  colors[offset] = color.r * intensity;
  colors[offset + 1] = color.g * intensity;
  colors[offset + 2] = color.b * intensity;
  if (glowColors) {
    glowColors[offset] = glowColor.r * glowIntensity;
    glowColors[offset + 1] = glowColor.g * glowIntensity;
    glowColors[offset + 2] = glowColor.b * glowIntensity;
  }
}

function densityForWidth(width) {
  if (width <= 600) return { nodes: 48, pixelRatio: 1.0, frameInterval: 1000 / 20, nodeSize: 0.081 };
  if (width <= 1050) return { nodes: 76, pixelRatio: 1.0, frameInterval: 1000 / 20, nodeSize: 0.094 };
  return { nodes: 112, pixelRatio: 1.0, frameInterval: 1000 / 20, nodeSize: 0.104 };
}

export default function ParticleTopologyScene({ theme = 'Glass' }) {
  const hostRef = useRef(null);
  const themeRef = useRef(theme);
  useEffect(() => { themeRef.current = theme; }, [theme]);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return undefined;

    let renderer;
    let animationFrame = 0;
    let pointsGeometry;
    let linesGeometry;
    let pulseGeometry;
    let pulseGlowGeometry;
    let rippleGeometry;
    let pointsMaterial;
    let linesMaterial;
    let pulseMaterial;
    let pulseGlowMaterial;
    let rippleMaterial;
    let points;
    let lines;
    let pulses;
    let pulseGlow;
    let ripples;
    let camera;
    let pointCount = 0;
    let edgeCount = 0;
    let edgeIndices;
    let baseLineColors;
    let lineColors;
    let linePositions;
    let pulseEdges;
    let pulsePositions;
    let pulseColors;
    let pulseGlowColors;
    let ripplePositions;
    let rippleColors;
    let maxFormingConnections = 0;
    let basePositions;
    let positions;
    let baseNodeColors;
    let nodeColors;
    let nodeHighlights;
    let nodeWarmth;
    let edgeWarmth;
    let nodePhases;
    let nodeDrift;
    let categories;
    let pointerX = 0;
    let pointerY = 0;
    let pointerTargetX = 0;
    let pointerTargetY = 0;
    let pointerStrength = 0;
    let pointerTargetStrength = 0;
    let pointerAmplitude = 0.18;
    let scrollTarget = 0;
    let scrollProgress = 0;
    let lastFrameTime = 0;
    let animationStartTime = 0;
    let networkStartTime = 0;
    let networkFormationEnd = 0;
    let transmissionStartTime = 0;
    let reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let connectionsComplete = false;
    let contextLost = false;
    let frameInterval = 1000 / 40;
    let viewWidth = 0;
    let viewHeight = 0;
    let lastActiveEdgeCount = -1;
    let lastActiveTransmissionCount = -1;
    let lastPrimarySurgeCycle = -1;
    let lastAnimationPhase = '';

    const scene = new THREE.Scene();
    const pulseColor = new THREE.Color();
    const trailColor = new THREE.Color();
    const contextCanvas = document.createElement('canvas');
    const setFallback = () => {
      host.dataset.renderMode = 'fallback';
    };

    let context;
    try {
      context = contextCanvas.getContext('webgl2', {
        alpha: true,
        antialias: false,
        powerPreference: 'low-power',
      });
    } catch (error) {
      setFallback();
      console.warn('Particle topology WebGL context is unavailable; using the static background.', error);
      return undefined;
    }

    if (!context) {
      setFallback();
      return undefined;
    }

    try {
      renderer = new THREE.WebGLRenderer({
        canvas: contextCanvas,
        context,
        alpha: true,
        antialias: false,
        powerPreference: 'low-power',
      });
    } catch (error) {
      setFallback();
      console.warn('Particle topology WebGL initialization failed; using the static background.', error);
      return undefined;
    }

    host.dataset.renderMode = 'webgl';
    renderer.setClearColor(0x000000, 0);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    host.appendChild(renderer.domElement);

    camera = new THREE.PerspectiveCamera(FIELD_OF_VIEW, 1, 0.1, 100);
    camera.position.set(0, 0, CAMERA_DISTANCE);
    camera.lookAt(0, 0, 0);

    const populateNodePositions = () => {
      const anchorsX = [-0.76, -0.38, 0, 0.38, 0.76];
      const anchorsY = [-0.08, 0.2, -0.18, 0.12, 0];
      const anchorsZ = [-0.7, 0.8, -0.4, 1, -1.2];
      const redCount = Math.max(1, Math.round(pointCount * 0.05));
      const neutralCount = Math.round(pointCount * 0.15);
      const neutralEnd = redCount + neutralCount;
      const color = new THREE.Color();

      for (let index = 0; index < pointCount; index += 1) {
        const offset = index * 3;
        const isThreat = index < redCount;
        const isNeutral = index >= redCount && index < neutralEnd;
        let cluster;
        let centerY;

        if (isThreat) {
          cluster = index % 2 === 0 ? 1 : 3;
          centerY = anchorsY[cluster] + (cluster === 1 ? 0.16 : -0.16);
          color.copy(COLORS.deepBlue).lerp(COLORS.primaryBlue, 0.55 + hash(index + 71) * 0.25);
          categories[index] = 2;
        } else {
          cluster = (index * 7 + Math.floor(hash(index + 211) * 5)) % anchorsX.length;
          centerY = anchorsY[cluster];
          if (isNeutral) {
            color.copy(COLORS.neutral).lerp(COLORS.deepBlue, 0.4);
            categories[index] = 0;
          } else if (hash(index + 107) > 0.9) {
            color.copy(COLORS.primaryBlue).lerp(COLORS.iceBlue, 0.38);
            categories[index] = 1;
          } else {
            color.copy(COLORS.deepBlue).lerp(COLORS.primaryBlue, 0.54 + hash(index + 107) * 0.36);
            categories[index] = 1;
          }
        }

        const xSpread = isThreat ? 0.035 : isNeutral ? 0.09 : 0.067;
        const ySpread = isThreat ? 0.05 : isNeutral ? 0.15 : 0.105;
        const depthSpread = isThreat ? 0.38 : isNeutral ? 1.1 : 0.82;
        const x = THREE.MathUtils.clamp(
          (anchorsX[cluster] * 0.42 + normal(index * 3 + 17) * xSpread * TOPOLOGY_SPACING) * TOPOLOGY_SCALE,
          -0.46,
          0.46,
        ) * viewWidth;
        const y = THREE.MathUtils.clamp(
          (centerY + normal(index * 3 + 53) * ySpread * TOPOLOGY_SPACING) * TOPOLOGY_SCALE,
          -0.43,
          0.43,
        ) * viewHeight;
        const z = anchorsZ[cluster] + normal(index * 3 + 89) * depthSpread;

        basePositions[offset] = x;
        basePositions[offset + 1] = y;
        basePositions[offset + 2] = z;
        positions[offset] = x;
        positions[offset + 1] = y;
        positions[offset + 2] = z;
        nodePhases[index] = hash(index * 17 + 401) * Math.PI * 2;
        nodeDrift[index] = 0.025 + hash(index * 19 + 503) * 0.055;
        baseNodeColors[offset] = color.r;
        baseNodeColors[offset + 1] = color.g;
        baseNodeColors[offset + 2] = color.b;
        nodeColors[offset] = color.r;
        nodeColors[offset + 1] = color.g;
        nodeColors[offset + 2] = color.b;
      }
    };

    const disposeNetwork = () => {
      if (points) scene.remove(points);
      if (lines) scene.remove(lines);
      if (pulses) scene.remove(pulses);
      if (pulseGlow) scene.remove(pulseGlow);
      if (ripples) scene.remove(ripples);
      if (pointsGeometry) pointsGeometry.dispose();
      if (linesGeometry) linesGeometry.dispose();
      if (pulseGeometry) pulseGeometry.dispose();
      if (pulseGlowGeometry) pulseGlowGeometry.dispose();
      if (rippleGeometry) rippleGeometry.dispose();
      if (pointsMaterial) pointsMaterial.dispose();
      if (linesMaterial) linesMaterial.dispose();
      if (pulseMaterial) pulseMaterial.dispose();
      if (pulseGlowMaterial) pulseGlowMaterial.dispose();
      if (rippleMaterial) rippleMaterial.dispose();
      points = undefined;
      lines = undefined;
      pulses = undefined;
      pulseGlow = undefined;
      ripples = undefined;
      pointsGeometry = undefined;
      linesGeometry = undefined;
      pulseGeometry = undefined;
      pulseGlowGeometry = undefined;
      rippleGeometry = undefined;
      pointsMaterial = undefined;
      linesMaterial = undefined;
      pulseMaterial = undefined;
      pulseGlowMaterial = undefined;
      rippleMaterial = undefined;
    };

    const rebuildNetwork = (density) => {
      disposeNetwork();
      pointCount = density.nodes;
      categories = new Uint8Array(pointCount);
      basePositions = new Float32Array(pointCount * 3);
      positions = new Float32Array(pointCount * 3);
      baseNodeColors = new Float32Array(pointCount * 3);
      nodeColors = new Float32Array(pointCount * 3);
      nodeHighlights = new Float32Array(pointCount);
      nodeWarmth = new Float32Array(pointCount);
      nodePhases = new Float32Array(pointCount);
      nodeDrift = new Float32Array(pointCount);
      populateNodePositions();

      const candidates = [];
      for (let first = 0; first < pointCount; first += 1) {
        const firstOffset = first * 3;
        for (let second = first + 1; second < pointCount; second += 1) {
          const secondOffset = second * 3;
          const dx = basePositions[firstOffset] - basePositions[secondOffset];
          const dy = basePositions[firstOffset + 1] - basePositions[secondOffset + 1];
          const dz = basePositions[firstOffset + 2] - basePositions[secondOffset + 2];
          candidates.push({ first, second, distance: dx * dx + dy * dy + dz * dz });
        }
      }
      candidates.sort((a, b) => a.distance - b.distance);

      const maxExtraConnections = Math.floor(pointCount * 0.38);
      const maxEdges = pointCount - 1 + maxExtraConnections;
      edgeIndices = new Uint32Array(maxEdges * 2);
      baseLineColors = new Float32Array(maxEdges * 6);
      lineColors = new Float32Array(maxEdges * 6);
      const parent = new Uint16Array(pointCount);
      const degree = new Uint8Array(pointCount);
      const selectedPairs = new Set();
      const blueInitialEdges = [];
      for (let index = 0; index < pointCount; index += 1) parent[index] = index;
      edgeCount = 0;

      const addEdge = (first, second, initial) => {
        const color = categories[first] === 0 || categories[second] === 0
          ? COLORS.deepBlue
          : COLORS.primaryBlue;
        const edge = edgeCount;
        const edgeOffset = edge * 2;
        const colorOffset = edge * 6;
        edgeIndices[edgeOffset] = first;
        edgeIndices[edgeOffset + 1] = second;
        for (let endpoint = 0; endpoint < 2; endpoint += 1) {
          const offset = colorOffset + endpoint * 3;
          baseLineColors[offset] = color.r;
          baseLineColors[offset + 1] = color.g;
          baseLineColors[offset + 2] = color.b;
        }
        if (initial && categories[first] !== 2 && categories[second] !== 2) blueInitialEdges.push(edge);
        selectedPairs.add(first * pointCount + second);
        degree[first] += 1;
        degree[second] += 1;
        edgeCount += 1;
      };

      const findRoot = (node) => {
        let root = node;
        while (parent[root] !== root) root = parent[root];
        while (parent[node] !== node) {
          const next = parent[node];
          parent[node] = root;
          node = next;
        }
        return root;
      };

      for (const candidate of candidates) {
        const firstRoot = findRoot(candidate.first);
        const secondRoot = findRoot(candidate.second);
        if (firstRoot !== secondRoot) {
          parent[firstRoot] = secondRoot;
          addEdge(candidate.first, candidate.second, true);
          if (edgeCount === pointCount - 1) break;
        }
      }
      const maxExtraDistance = viewWidth * 0.24;
      for (const candidate of candidates) {
        if (edgeCount >= pointCount - 1 + maxExtraConnections) break;
        if (candidate.distance > maxExtraDistance * maxExtraDistance) break;
        const key = candidate.first * pointCount + candidate.second;
        if (selectedPairs.has(key) || degree[candidate.first] >= 4 || degree[candidate.second] >= 4) continue;
        addEdge(candidate.first, candidate.second, false);
      }

      const linePositionArray = new Float32Array(edgeCount * 6);
      linePositions = linePositionArray;
      pulseEdges = new Uint32Array(Math.min(3, blueInitialEdges.length));
      for (let pulse = 0; pulse < pulseEdges.length; pulse += 1) {
        pulseEdges[pulse] = blueInitialEdges[Math.floor((pulse + 0.5) * blueInitialEdges.length / pulseEdges.length)];
      }
      maxFormingConnections = Math.min(edgeCount, Math.ceil(CONNECTION_FADE_DURATION / CONNECTION_INTERVAL) + 1);
      const pulseCapacity = pulseEdges.length * PULSE_VERTICES_PER_CONNECTION;
      pulsePositions = new Float32Array(pulseCapacity * 3);
      pulseColors = new Float32Array(pulseCapacity * 3);
      pulseGlowColors = new Float32Array(pulseCapacity * 3);
      edgeWarmth = new Float32Array(edgeCount);
      const rippleCapacity = maxFormingConnections * 2 + pulseEdges.length;
      ripplePositions = new Float32Array(rippleCapacity * RIPPLE_SEGMENTS * 2 * 3);
      rippleColors = new Float32Array(ripplePositions.length);

      pointsGeometry = new THREE.BufferGeometry();
      const pointPositionAttribute = new THREE.BufferAttribute(positions, 3).setUsage(THREE.DynamicDrawUsage);
      pointsGeometry.setAttribute('position', pointPositionAttribute);
      pointsGeometry.setAttribute('color', new THREE.BufferAttribute(nodeColors, 3));
      points = new THREE.Points(
        pointsGeometry,
        new THREE.PointsMaterial({
          size: density.nodeSize,
          sizeAttenuation: true,
          vertexColors: true,
          transparent: true,
          opacity: 0.9,
          depthWrite: false,
        }),
      );
      pointsMaterial = points.material;
      points.frustumCulled = false;
      scene.add(points);

      linesGeometry = new THREE.BufferGeometry();
      const linePositionAttribute = new THREE.BufferAttribute(linePositionArray, 3).setUsage(THREE.DynamicDrawUsage);
      const lineColorAttribute = new THREE.BufferAttribute(lineColors, 3).setUsage(THREE.DynamicDrawUsage);
      linesGeometry.setAttribute('position', linePositionAttribute);
      linesGeometry.setAttribute('color', lineColorAttribute);
      linesGeometry.setDrawRange(0, 0);
      lines = new THREE.LineSegments(
        linesGeometry,
        new THREE.LineBasicMaterial({
          vertexColors: true,
          transparent: true,
          opacity: 0.38,
          depthWrite: false,
        }),
      );
      linesMaterial = lines.material;
      lines.frustumCulled = false;
      scene.add(lines);

      pulseGeometry = new THREE.BufferGeometry();
      const pulsePositionAttribute = new THREE.BufferAttribute(pulsePositions, 3).setUsage(THREE.DynamicDrawUsage);
      pulseGeometry.setAttribute('position', pulsePositionAttribute);
      pulseGeometry.setAttribute('color', new THREE.BufferAttribute(pulseColors, 3).setUsage(THREE.DynamicDrawUsage));
      pulseGeometry.setDrawRange(0, 0);
      pulseGlowGeometry = new THREE.BufferGeometry();
      pulseGlowGeometry.setAttribute('position', pulsePositionAttribute);
      pulseGlowGeometry.setAttribute(
        'color',
        new THREE.BufferAttribute(pulseGlowColors, 3).setUsage(THREE.DynamicDrawUsage),
      );
      pulseGlowGeometry.setDrawRange(0, 0);
      pulseGlow = new THREE.Points(
        pulseGlowGeometry,
        new THREE.PointsMaterial({
          color: 0xffffff,
          vertexColors: true,
          size: density.nodeSize * 6.2,
          sizeAttenuation: true,
          transparent: true,
          opacity: 0.34,
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        }),
      );
      pulseGlowMaterial = pulseGlow.material;
      pulseGlow.frustumCulled = false;
      pulseGlow.renderOrder = 2;
      scene.add(pulseGlow);
      pulses = new THREE.Points(
        pulseGeometry,
        new THREE.PointsMaterial({
          color: 0xffffff,
          vertexColors: true,
          size: density.nodeSize * 3.2,
          sizeAttenuation: true,
          transparent: true,
          opacity: 0.96,
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        }),
      );
      pulseMaterial = pulses.material;
      pulses.frustumCulled = false;
      pulses.renderOrder = 3;
      scene.add(pulses);

      rippleGeometry = new THREE.BufferGeometry();
      rippleGeometry.setAttribute(
        'position',
        new THREE.BufferAttribute(ripplePositions, 3).setUsage(THREE.DynamicDrawUsage),
      );
      rippleGeometry.setAttribute(
        'color',
        new THREE.BufferAttribute(rippleColors, 3).setUsage(THREE.DynamicDrawUsage),
      );
      rippleGeometry.setDrawRange(0, 0);
      ripples = new THREE.LineSegments(
        rippleGeometry,
        new THREE.LineBasicMaterial({
          vertexColors: true,
          transparent: true,
          opacity: 0.76,
          depthWrite: false,
        }),
      );
      ripples.frustumCulled = false;
      scene.add(ripples);

      networkFormationEnd = FORMATION_DELAY
        + Math.max(0, edgeCount - 1) * CONNECTION_INTERVAL
        + CONNECTION_FADE_DURATION;
      transmissionStartTime = networkFormationEnd + POST_FORMATION_PAUSE;
      networkStartTime = performance.now();
      connectionsComplete = false;
      host.dataset.nodeCount = String(pointCount);
      host.dataset.totalConnections = String(edgeCount);
      host.dataset.phase = 'forming-nodes';
      host.dataset.activeTransmissions = '0';
      lastActiveEdgeCount = -1;
      lastActiveTransmissionCount = -1;
      lastAnimationPhase = 'forming-nodes';
    };

    const updateLayout = () => {
      const width = Math.max(window.innerWidth, 320);
      const height = Math.max(window.innerHeight, 320);
      const density = densityForWidth(width);
      const distance = CAMERA_DISTANCE;
      viewHeight = 2 * distance * Math.tan(THREE.MathUtils.degToRad(FIELD_OF_VIEW / 2));
      viewWidth = viewHeight * width / height;
      frameInterval = density.frameInterval;
      camera.aspect = width / height;
      camera.updateProjectionMatrix();

      if (pointCount !== density.nodes) rebuildNetwork(density);
      else populateNodePositions();

      pointsMaterial.size = density.nodeSize;
      pulseMaterial.size = density.nodeSize * 3.2;
      pulseGlowMaterial.size = density.nodeSize * 6.2;
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, density.pixelRatio));
      renderer.setSize(width, height, false);
    };

    const updateNodes = (time, delta) => {
      const easing = Math.min(1, delta * 4);
      pointerStrength += (pointerTargetStrength - pointerStrength) * easing;
      pointerX += (pointerTargetX - pointerX) * easing;
      pointerY += (pointerTargetY - pointerY) * easing;

      for (let index = 0; index < pointCount; index += 1) {
        const offset = index * 3;
        const phase = nodePhases[index];
        const drift = nodeDrift[index];
        const x = basePositions[offset] + Math.sin(time * 0.42 + phase) * drift;
        const y = basePositions[offset + 1] + Math.cos(time * 0.34 + phase * 1.37) * drift * 0.78;
        const z = basePositions[offset + 2] + Math.sin(time * 0.29 + phase * 1.73) * drift * 1.8;
        const dx = x - pointerX;
        const dy = y - pointerY;
        const distance = Math.sqrt(dx * dx + dy * dy);
        const radius = 4.2;
        const influence = Math.max(0, 1 - distance / radius);
        const repulsion = influence * influence * pointerStrength * pointerAmplitude
          * (distance > 0.001 ? 1 / distance : 0);
        const ripple = Math.sin(distance * 2.5 - time * 2.6)
          * Math.exp(-distance * 0.72) * pointerStrength * 0.1;

        positions[offset] = x + dx * repulsion;
        positions[offset + 1] = y + dy * repulsion;
        positions[offset + 2] = z + influence * pointerStrength * 0.08 + ripple;
      }
      pointsGeometry.attributes.position.needsUpdate = true;
    };

    const writeRipple = (ringIndex, centerOffset, radius, intensity, color = COLORS.iceBlue) => {
      const ringOffset = ringIndex * RIPPLE_SEGMENTS * 2 * 3;
      for (let segment = 0; segment < RIPPLE_SEGMENTS; segment += 1) {
        const startAngle = (segment / RIPPLE_SEGMENTS) * Math.PI * 2;
        const endAngle = ((segment + 1) / RIPPLE_SEGMENTS) * Math.PI * 2;
        for (let endpoint = 0; endpoint < 2; endpoint += 1) {
          const angle = endpoint === 0 ? startAngle : endAngle;
          const offset = ringOffset + (segment * 2 + endpoint) * 3;
          ripplePositions[offset] = positions[centerOffset] + Math.cos(angle) * radius;
          ripplePositions[offset + 1] = positions[centerOffset + 1] + Math.sin(angle) * radius;
          ripplePositions[offset + 2] = positions[centerOffset + 2] + 0.06;
          rippleColors[offset] = color.r * intensity;
          rippleColors[offset + 1] = color.g * intensity;
          rippleColors[offset + 2] = color.b * intensity;
        }
      }
    };

    const writePulseTrail = (first, second, progress, intensity, startIndex, trailScale = 1) => {
      let nextIndex = startIndex;
      for (let trail = 0; trail < PULSE_TRAIL_COUNT; trail += 1) {
        const trailProgress = progress - (trail + 1) * 0.095;
        if (trailProgress <= 0) continue;

        trailColor.copy(COLORS.pulseTrail).lerp(COLORS.outerWarmth, trail * 0.16);
        const fadeIn = THREE.MathUtils.smoothstep(trailProgress, 0, 0.16);
        const trailIntensity = intensity * (0.62 / (trail + 1)) * fadeIn * trailScale;
        writePulseVertex(
          pulsePositions,
          pulseColors,
          nextIndex,
          THREE.MathUtils.lerp(positions[first], positions[second], trailProgress),
          THREE.MathUtils.lerp(positions[first + 1], positions[second + 1], trailProgress),
          THREE.MathUtils.lerp(positions[first + 2], positions[second + 2], trailProgress) + 0.06,
          trailIntensity,
          trailColor,
          pulseGlowColors,
          trailIntensity * 0.32,
          COLORS.outerWarmth,
        );
        nextIndex += 1;
      }
      return nextIndex;
    };

    const updateConnections = (time, showAll = false, visibility = 1, connectionInterval = CONNECTION_INTERVAL) => {
      const activeEdges = showAll
        ? edgeCount
        : time < FORMATION_DELAY
          ? 0
          : Math.min(edgeCount, Math.floor((time - FORMATION_DELAY) / connectionInterval) + 1);

      if (activeEdges !== lastActiveEdgeCount) {
        host.dataset.activeConnections = String(activeEdges);
        lastActiveEdgeCount = activeEdges;
      }
      linesGeometry.setDrawRange(0, activeEdges * 2);
      nodeHighlights.fill(0);
      let visibleRings = 0;

      for (let edge = 0; edge < activeEdges; edge += 1) {
        const edgeOffset = edge * 2;
        const first = edgeIndices[edgeOffset] * 3;
        const second = edgeIndices[edgeOffset + 1] * 3;
        const positionOffset = edge * 6;
        const start = FORMATION_DELAY + edge * connectionInterval;
        const elapsed = time - start;
        const progress = showAll
          ? 1
          : THREE.MathUtils.clamp(elapsed / CONNECTION_FADE_DURATION, 0, 1);
        const lineProgress = showAll
          ? 1
          : THREE.MathUtils.smoothstep(elapsed, 0, CONNECTION_FADE_DURATION);
        const fadeCycle = time % 6;
        const fadingEdge = Math.floor(time / 6) % Math.max(activeEdges, 1);
        const occasionalFade = !showAll && edge === fadingEdge && fadeCycle < 1.2
          ? 1 - 0.38 * Math.sin((fadeCycle / 1.2) * Math.PI)
          : 1;
        const midpointX = (positions[first] + positions[second]) * 0.5;
        const midpointY = (positions[first + 1] + positions[second + 1]) * 0.5;
        const pointerDistance = Math.sqrt((midpointX - pointerX) ** 2 + (midpointY - pointerY) ** 2);
        const pointerResponse = 1 + Math.max(0, 1 - pointerDistance / 4.5) * pointerStrength * 0.24;
        const intensity = lineProgress * occasionalFade * pointerResponse * visibility;
        const formationHighlight = !showAll && elapsed >= 0 && elapsed <= CONNECTION_FADE_DURATION
          ? Math.sin(progress * Math.PI) * 0.28
          : 0;
        const baseColorOffset = edge * 6;

        for (let component = 0; component < 3; component += 1) {
          const destinationOffset = positionOffset + component;
          const endPosition = THREE.MathUtils.lerp(positions[first + component], positions[second + component], lineProgress);
          linePositions[destinationOffset] = positions[first + component];
          linePositions[destinationOffset + 3] = endPosition;
          const baseStartColor = baseLineColors[baseColorOffset + component];
          const baseEndColor = baseLineColors[baseColorOffset + 3 + component];
          const iceComponent = component === 0
            ? COLORS.iceBlue.r
            : component === 1
              ? COLORS.iceBlue.g
              : COLORS.iceBlue.b;
          const startHighlight = THREE.MathUtils.lerp(baseStartColor, iceComponent, formationHighlight * 0.25);
          const endHighlight = THREE.MathUtils.lerp(baseEndColor, iceComponent, formationHighlight);
          lineColors[destinationOffset] = startHighlight * intensity;
          lineColors[destinationOffset + 3] = endHighlight * intensity;
        }

        if (!showAll && elapsed >= 0 && elapsed <= CONNECTION_FADE_DURATION) {
          const endpointGlow = Math.sin(progress * Math.PI) * 0.34;
          const firstNode = edgeIndices[edgeOffset];
          const secondNode = edgeIndices[edgeOffset + 1];
          nodeHighlights[firstNode] = Math.max(nodeHighlights[firstNode], endpointGlow);
          nodeHighlights[secondNode] = Math.max(nodeHighlights[secondNode], endpointGlow);

          if (visibleRings < maxFormingConnections * 2) {
            const rippleRadius = 0.08 + progress * 0.44;
            const rippleStrength = Math.sin(progress * Math.PI) * 0.48 * visibility;
            writeRipple(visibleRings, first, rippleRadius, rippleStrength);
            visibleRings += 1;
            writeRipple(visibleRings, second, rippleRadius, rippleStrength);
            visibleRings += 1;
          }
        }
      }

      for (let node = 0; node < pointCount; node += 1) {
        const offset = node * 3;
        const highlight = nodeHighlights[node];
        const revealStart = (nodePhases[node] / (Math.PI * 2)) * NODE_REVEAL_DURATION;
        const reveal = showAll
          ? 1
          : THREE.MathUtils.smoothstep(time, revealStart, revealStart + NODE_REVEAL_FADE_DURATION);
        nodeColors[offset] = THREE.MathUtils.lerp(baseNodeColors[offset], COLORS.iceBlue.r, highlight) * reveal * visibility;
        nodeColors[offset + 1] = THREE.MathUtils.lerp(baseNodeColors[offset + 1], COLORS.iceBlue.g, highlight) * reveal * visibility;
        nodeColors[offset + 2] = THREE.MathUtils.lerp(baseNodeColors[offset + 2], COLORS.iceBlue.b, highlight) * reveal * visibility;
      }
      pointsGeometry.attributes.color.needsUpdate = true;

      if (activeEdges > 0) {
        linesGeometry.attributes.position.needsUpdate = true;
        linesGeometry.attributes.color.needsUpdate = true;
      }
      rippleGeometry.setDrawRange(0, visibleRings * RIPPLE_SEGMENTS * 2);
      if (visibleRings > 0) {
        rippleGeometry.attributes.position.needsUpdate = true;
        rippleGeometry.attributes.color.needsUpdate = true;
      }
      return activeEdges;
    };

    const markSurgeNeighborhood = (edge, sourceIndex, destinationIndex, strength) => {
      if (strength <= 0.02) return;
      edgeWarmth[edge] = Math.max(edgeWarmth[edge], strength * 0.9);
      nodeWarmth[sourceIndex] = Math.max(nodeWarmth[sourceIndex], strength * 0.42);
      nodeWarmth[destinationIndex] = Math.max(nodeWarmth[destinationIndex], strength * 0.42);

      for (let adjacentEdge = 0; adjacentEdge < edgeCount; adjacentEdge += 1) {
        if (adjacentEdge === edge) continue;
        const first = edgeIndices[adjacentEdge * 2];
        const second = edgeIndices[adjacentEdge * 2 + 1];
        if (
          first !== sourceIndex
          && second !== sourceIndex
          && first !== destinationIndex
          && second !== destinationIndex
        ) continue;

        edgeWarmth[adjacentEdge] = Math.max(edgeWarmth[adjacentEdge], strength * 0.34);
        const neighbor = first === sourceIndex || first === destinationIndex ? second : first;
        nodeWarmth[neighbor] = Math.max(nodeWarmth[neighbor], strength * 0.2);
      }
    };

    const markDestinationImpact = (destinationIndex, strength) => {
      nodeWarmth[destinationIndex] = Math.max(nodeWarmth[destinationIndex], strength);
      for (let adjacentEdge = 0; adjacentEdge < edgeCount; adjacentEdge += 1) {
        const first = edgeIndices[adjacentEdge * 2];
        const second = edgeIndices[adjacentEdge * 2 + 1];
        if (first !== destinationIndex && second !== destinationIndex) continue;

        edgeWarmth[adjacentEdge] = Math.max(edgeWarmth[adjacentEdge], strength * 0.24);
        const neighbor = first === destinationIndex ? second : first;
        nodeWarmth[neighbor] = Math.max(nodeWarmth[neighbor], strength * 0.22);
      }
    };

    const applyTransmissionHighlights = () => {
      for (let edge = 0; edge < edgeCount; edge += 1) {
        const warmth = edgeWarmth[edge];
        if (warmth <= 0) continue;
        const offset = edge * 6;
        for (let endpoint = 0; endpoint < 2; endpoint += 1) {
          const colorOffset = offset + endpoint * 3;
          lineColors[colorOffset] = THREE.MathUtils.lerp(
            lineColors[colorOffset],
            COLORS.pulseMain.r,
            warmth * 0.82,
          );
          lineColors[colorOffset + 1] = THREE.MathUtils.lerp(
            lineColors[colorOffset + 1],
            COLORS.pulseMain.g,
            warmth * 0.82,
          );
          lineColors[colorOffset + 2] = THREE.MathUtils.lerp(
            lineColors[colorOffset + 2],
            COLORS.pulseMain.b,
            warmth * 0.82,
          );
        }
      }
      linesGeometry.attributes.color.needsUpdate = true;

      for (let node = 0; node < pointCount; node += 1) {
        const warmth = nodeWarmth[node];
        if (warmth <= 0) continue;
        const offset = node * 3;
        nodeColors[offset] = THREE.MathUtils.lerp(nodeColors[offset], COLORS.pulseCore.r, warmth);
        nodeColors[offset + 1] = THREE.MathUtils.lerp(nodeColors[offset + 1], COLORS.pulseCore.g, warmth);
        nodeColors[offset + 2] = THREE.MathUtils.lerp(nodeColors[offset + 2], COLORS.pulseCore.b, warmth);
      }
      pointsGeometry.attributes.color.needsUpdate = true;
    };

    const updatePulses = (time, showAll = false, currentTransmissionStart = transmissionStartTime) => {
      let visiblePulses = 0;
      let activeTransmissions = 0;
      let visibleImpactRings = 0;
      let hasWarmHighlights = false;

      if (!showAll && time >= currentTransmissionStart && pulseEdges.length > 0) {
        nodeWarmth.fill(0);
        edgeWarmth.fill(0);
        const transmissionTime = time - currentTransmissionStart;

        const renderTransmission = (edge, eventAge, cycleIndex, isPrimary) => {
          const edgeOffset = edge * 2;
          const forward = (cycleIndex + (isPrimary ? 0 : 1)) % 2 === 0;
          const sourceIndex = edgeIndices[edgeOffset + (forward ? 0 : 1)];
          const destinationIndex = edgeIndices[edgeOffset + (forward ? 1 : 0)];
          const source = sourceIndex * 3;
          const destination = destinationIndex * 3;
          const speedVariation = 0.92 + hash(cycleIndex * 31 + (isPrimary ? 7 : 19)) * 0.16;
          const travelDuration = (isPrimary ? 1.08 : 0.82) * speedVariation;
          const impactAge = eventAge - travelDuration;
          const isSurgeBurst = isPrimary && cycleIndex % 3 === 0;
          const burstEnvelope = isSurgeBurst && eventAge < travelDuration
            ? Math.sin((eventAge / travelDuration) * Math.PI)
            : 0;

          if (eventAge < travelDuration) {
            const progress = eventAge / travelDuration;
            const pulseEnvelope = Math.sin(progress * Math.PI);
            const headIntensity = isPrimary
              ? 1.02 + pulseEnvelope * 0.28 + burstEnvelope * 0.36
              : 0.72 + pulseEnvelope * 0.2;
            pulseColor.copy(COLORS.pulseMain).lerp(COLORS.pulseCore, isPrimary ? 0.78 : 0.62);
            writePulseVertex(
              pulsePositions,
              pulseColors,
              visiblePulses,
              THREE.MathUtils.lerp(positions[source], positions[destination], progress),
              THREE.MathUtils.lerp(positions[source + 1], positions[destination + 1], progress),
              THREE.MathUtils.lerp(positions[source + 2], positions[destination + 2], progress) + 0.08,
              headIntensity,
              pulseColor,
              pulseGlowColors,
              0.36 + burstEnvelope * 0.48,
              COLORS.outerWarmth,
            );
            visiblePulses += 1;
            visiblePulses = writePulseTrail(
              source,
              destination,
              progress,
              headIntensity,
              visiblePulses,
              isSurgeBurst ? 1.24 : 0.86,
            );

            if (isSurgeBurst) {
              for (let follower = 0; follower < SURGE_FOLLOWER_COUNT; follower += 1) {
                const followerProgress = progress - (follower + 1) * 0.17;
                if (followerProgress <= 0) continue;
                writePulseVertex(
                  pulsePositions,
                  pulseColors,
                  visiblePulses,
                  THREE.MathUtils.lerp(positions[source], positions[destination], followerProgress),
                  THREE.MathUtils.lerp(positions[source + 1], positions[destination + 1], followerProgress),
                  THREE.MathUtils.lerp(positions[source + 2], positions[destination + 2], followerProgress) + 0.08,
                  headIntensity * (0.44 / (follower + 1)),
                  COLORS.pulseMain,
                  pulseGlowColors,
                  burstEnvelope * (0.26 / (follower + 1)),
                  COLORS.outerWarmth,
                );
                visiblePulses += 1;
              }
            }

            if (isSurgeBurst) {
              markSurgeNeighborhood(edge, sourceIndex, destinationIndex, burstEnvelope);
              hasWarmHighlights = hasWarmHighlights || burstEnvelope > 0.02;
            }
            activeTransmissions += 1;
            return;
          }

          if (impactAge < 0 || impactAge >= IMPACT_DURATION) return;
          const impactProgress = impactAge / IMPACT_DURATION;
          const impactFade = 1 - THREE.MathUtils.smoothstep(impactProgress, 0, 1);
          const impactStrength = impactFade * (isPrimary ? 1 : 0.74);
          const ringColor = pulseColor.copy(COLORS.outerWarmth).lerp(COLORS.pulseMain, impactFade * 0.66);
          writeRipple(
            visibleImpactRings,
            destination,
            0.08 + THREE.MathUtils.smoothstep(impactProgress, 0, 1) * 0.62,
            impactStrength * 0.9,
            ringColor,
          );
          visibleImpactRings += 1;
          writePulseVertex(
            pulsePositions,
            pulseColors,
            visiblePulses,
            positions[destination],
            positions[destination + 1],
            positions[destination + 2] + 0.08,
            impactStrength * 1.32,
            COLORS.pulseCore,
            pulseGlowColors,
            impactStrength * 0.92,
            COLORS.outerWarmth,
          );
          visiblePulses += 1;
          markDestinationImpact(destinationIndex, impactStrength);
          hasWarmHighlights = hasWarmHighlights || impactStrength > 0.02;
          activeTransmissions += 1;
        };

        const primaryCycle = Math.floor(transmissionTime / DATA_SURGE_INTERVAL);
        const primaryAge = transmissionTime - primaryCycle * DATA_SURGE_INTERVAL;
        if (primaryCycle !== lastPrimarySurgeCycle) {
          host.dataset.primarySurgeCycle = String(primaryCycle);
          lastPrimarySurgeCycle = primaryCycle;
        }
        renderTransmission(
          pulseEdges[primaryCycle % pulseEdges.length],
          primaryAge,
          primaryCycle,
          true,
        );

        if (transmissionTime >= DATA_SURGE_INTERVAL * 0.5) {
          const secondaryCycle = Math.floor(
            (transmissionTime - DATA_SURGE_INTERVAL * 0.5) / DATA_SURGE_INTERVAL,
          );
          const secondaryStart = DATA_SURGE_INTERVAL * 0.5 + secondaryCycle * DATA_SURGE_INTERVAL;
          renderTransmission(
            pulseEdges[(secondaryCycle + 2) % pulseEdges.length],
            transmissionTime - secondaryStart,
            secondaryCycle,
            false,
          );
        }

        rippleGeometry.setDrawRange(0, visibleImpactRings * RIPPLE_SEGMENTS * 2);
        if (visibleImpactRings > 0) {
          rippleGeometry.attributes.position.needsUpdate = true;
          rippleGeometry.attributes.color.needsUpdate = true;
        }
      } else if (showAll) {
        for (let pulse = 0; pulse < pulseEdges.length; pulse += 1) {
          const edge = pulseEdges[pulse];
          const edgeOffset = edge * 2;
          const first = edgeIndices[edgeOffset] * 3;
          const second = edgeIndices[edgeOffset + 1] * 3;
          writePulseVertex(
            pulsePositions,
            pulseColors,
            visiblePulses,
            THREE.MathUtils.lerp(positions[first], positions[second], 0.5),
            THREE.MathUtils.lerp(positions[first + 1], positions[second + 1], 0.5),
            THREE.MathUtils.lerp(positions[first + 2], positions[second + 2], 0.5) + 0.06,
            0.36,
          );
          visiblePulses += 1;
        }
      }

      if (activeTransmissions !== lastActiveTransmissionCount) {
        host.dataset.activeTransmissions = String(activeTransmissions);
        lastActiveTransmissionCount = activeTransmissions;
      }
      pulseGeometry.setDrawRange(0, visiblePulses);
      pulseGlowGeometry.setDrawRange(showAll ? 0 : visiblePulses);
      if (visiblePulses > 0) {
        pulseGeometry.attributes.position.needsUpdate = true;
        pulseGeometry.attributes.color.needsUpdate = true;
        pulseGlowGeometry.attributes.color.needsUpdate = true;
      }
      return hasWarmHighlights;
    };

    const renderStatic = () => {
      connectionsComplete = true;
      updateNodes(0, 0);
      updateConnections(0, true);
      updatePulses(0, true);
      host.dataset.phase = 'static';
      delete host.dataset.cycle;
      delete host.dataset.cyclePhase;
      renderer.render(scene, camera);
    };

    const renderFrame = (now) => {
      animationFrame = 0;
      if (contextLost || document.hidden) return;
      if (reducedMotion) {
        renderStatic();
        return;
      }
      if (now - lastFrameTime < frameInterval) {
        animationFrame = window.requestAnimationFrame(renderFrame);
        return;
      }

      const delta = lastFrameTime ? Math.min((now - lastFrameTime) / 1000, 0.05) : 1 / 30;
      lastFrameTime = now;
      const time = (now - animationStartTime) / 1000;
      const elapsedNetworkTime = (now - networkStartTime) / 1000;
      const cycleEnabled = themeRef.current.toLowerCase() === 'glass';
      const cycleIndex = cycleEnabled ? Math.floor(elapsedNetworkTime / GLASS_RECREATION_INTERVAL) : 0;
      const networkTime = cycleEnabled
        ? elapsedNetworkTime - cycleIndex * GLASS_RECREATION_INTERVAL
        : elapsedNetworkTime;
      const connectionInterval = cycleEnabled
        ? Math.min(CONNECTION_INTERVAL, GLASS_CONNECTION_FORMATION_WINDOW / Math.max(edgeCount, 1))
        : CONNECTION_INTERVAL;
      const currentFormationEnd = FORMATION_DELAY
        + Math.max(0, edgeCount - 1) * connectionInterval
        + CONNECTION_FADE_DURATION;
      const currentTransmissionStart = currentFormationEnd + POST_FORMATION_PAUSE;
      const isResetting = cycleEnabled
        && networkTime >= GLASS_RECREATION_INTERVAL - GLASS_RESET_FADE_DURATION;
      const connectionTime = isResetting ? currentFormationEnd : networkTime;
      const pulseTime = isResetting ? currentTransmissionStart - 0.001 : networkTime;
      const visibility = isResetting
        ? THREE.MathUtils.clamp(
          (GLASS_RECREATION_INTERVAL - networkTime) / GLASS_RESET_FADE_DURATION,
          0,
          1,
        )
        : 1;
      updateNodes(time, delta);
      scrollProgress += (scrollTarget - scrollProgress) * Math.min(1, delta * 3);
      updateConnections(connectionTime, connectionsComplete, visibility, connectionInterval);
      const hasWarmHighlights = updatePulses(pulseTime, connectionsComplete, currentTransmissionStart);
      if (hasWarmHighlights) applyTransmissionHighlights();
      const phase = isResetting
        ? 'resetting'
        : networkTime < FORMATION_DELAY
          ? 'forming-nodes'
          : networkTime < currentFormationEnd
            ? 'forming-network'
            : networkTime < currentTransmissionStart
              ? 'formation-pause'
              : 'transmitting';
      if (cycleEnabled) {
        host.dataset.cycle = String(cycleIndex);
        host.dataset.cyclePhase = phase;
      } else {
        delete host.dataset.cycle;
        delete host.dataset.cyclePhase;
      }
      if (phase !== lastAnimationPhase) {
        host.dataset.phase = phase;
        lastAnimationPhase = phase;
      }

      const parallaxX = (pointerX / Math.max(viewWidth, 1)) * 0.32;
      const parallaxY = (pointerY / Math.max(viewHeight, 1)) * 0.22;
      camera.position.set(parallaxX, parallaxY - scrollProgress * 0.18, CAMERA_DISTANCE - scrollProgress * 0.45);
      camera.lookAt(parallaxX * 0.22, parallaxY * 0.18, 0);
      renderer.render(scene, camera);
      animationFrame = window.requestAnimationFrame(renderFrame);
    };

    const scheduleRender = () => {
      if (animationFrame || document.hidden || contextLost) return;
      if (reducedMotion) renderStatic();
      else animationFrame = window.requestAnimationFrame(renderFrame);
    };

    const onResize = () => {
      updateLayout();
      lastFrameTime = 0;
      scheduleRender();
    };
    const onPointerMove = (event) => {
      if (reducedMotion) return;
      pointerTargetX = (event.clientX / Math.max(window.innerWidth, 1) - 0.5) * viewWidth;
      pointerTargetY = (0.5 - event.clientY / Math.max(window.innerHeight, 1)) * viewHeight;
      pointerAmplitude = event.pointerType === 'touch' ? 0.08 : 0.18;
      pointerTargetStrength = event.pointerType === 'touch' ? 0.45 : 1;
    };
    const fadePointer = () => {
      pointerTargetStrength = 0;
    };
    const onScroll = () => {
      const scrollable = Math.max(document.documentElement.scrollHeight - window.innerHeight, 1);
      scrollTarget = Math.min(1, Math.max(0, window.scrollY / scrollable));
    };
    const onVisibilityChange = () => {
      if (document.hidden) {
        if (animationFrame) window.cancelAnimationFrame(animationFrame);
        animationFrame = 0;
      } else {
        lastFrameTime = 0;
        scheduleRender();
      }
    };
    const onMotionChange = (event) => {
      const wasReducedMotion = reducedMotion;
      reducedMotion = event.matches;
      if (reducedMotion) {
        pointerTargetStrength = 0;
        pointerStrength = 0;
        pointerX = 0;
        pointerY = 0;
      } else if (wasReducedMotion) {
        networkStartTime = performance.now();
        connectionsComplete = false;
        lastActiveEdgeCount = -1;
        lastActiveTransmissionCount = -1;
      }
      if (animationFrame) window.cancelAnimationFrame(animationFrame);
      animationFrame = 0;
      lastFrameTime = 0;
      scheduleRender();
    };
    const onContextLost = (event) => {
      event.preventDefault();
      contextLost = true;
      if (animationFrame) window.cancelAnimationFrame(animationFrame);
      animationFrame = 0;
      setFallback();
      renderer.domElement.style.display = 'none';
    };

    const motionPreference = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onPointerLeave = () => fadePointer();
    const onTouchCancel = () => fadePointer();
    const onWindowBlur = () => fadePointer();

    updateLayout();
    animationStartTime = performance.now();
    renderer.domElement.addEventListener('webglcontextlost', onContextLost, false);
    window.addEventListener('resize', onResize, { passive: true });
    window.addEventListener('pointermove', onPointerMove, { passive: true });
    document.documentElement.addEventListener('mouseleave', onPointerLeave, { passive: true });
    window.addEventListener('pointercancel', onTouchCancel, { passive: true });
    window.addEventListener('blur', onWindowBlur, { passive: true });
    window.addEventListener('scroll', onScroll, { passive: true });
    document.addEventListener('visibilitychange', onVisibilityChange);
    motionPreference.addEventListener('change', onMotionChange);
    onScroll();
    scheduleRender();

    return () => {
      if (animationFrame) window.cancelAnimationFrame(animationFrame);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('pointermove', onPointerMove);
      document.documentElement.removeEventListener('mouseleave', onPointerLeave);
      window.removeEventListener('pointercancel', onTouchCancel);
      window.removeEventListener('blur', onWindowBlur);
      window.removeEventListener('scroll', onScroll);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      motionPreference.removeEventListener('change', onMotionChange);
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      disposeNetwork();
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, []);

  return <div className="particle-topology-scene" ref={hostRef} aria-hidden="true" />;
}
