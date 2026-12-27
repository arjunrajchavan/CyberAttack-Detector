import { useEffect, useState } from 'react';
import './ParticleTopology.css';

export default function ParticleTopology({ theme = 'Glass' }) {
  const [Scene, setScene] = useState(null);
  const themeName = theme.toLowerCase();

  useEffect(() => {
    let active = true;
    import('./ParticleTopologyScene.jsx')
      .then((module) => {
        if (active) setScene(() => module.default);
      })
      .catch((error) => {
        if (active) console.warn('Particle topology module failed to load; using the static background.', error);
      });

    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="particle-topology" data-theme={themeName} aria-hidden="true">
      <div className="particle-topology-waves">
        <div className="particle-topology-wave wave-one" />
        <div className="particle-topology-wave wave-two" />
        <div className="particle-topology-wave wave-three" />
      </div>
      {Scene && <Scene theme={theme} />}
    </div>
  );
}
