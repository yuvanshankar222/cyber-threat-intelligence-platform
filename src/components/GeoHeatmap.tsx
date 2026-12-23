import { useEffect, useRef, useState } from 'react';
import L from 'leaflet';
import type { DashboardSummary } from '../types';

interface GeoHeatmapProps {
  points: DashboardSummary['geoPoints'];
  onSelectIndicator: (id: string) => void;
  heightClass?: string;
  highlightedIds?: Set<string>;
  focusPoint?: { lat: number; lon: number; id: string } | null;
}

export function GeoHeatmap({
  points,
  onSelectIndicator,
  heightClass = 'h-[320px]',
  highlightedIds,
  focusPoint,
}: GeoHeatmapProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<L.Map | null>(null);
  const layerRef = useRef<L.LayerGroup | null>(null);
  const markersRef = useRef<Map<string, L.CircleMarker>>(new Map());
  const [tileError, setTileError] = useState(false);

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;

    const map = L.map(containerRef.current, {
      center: [24, 15],
      zoom: 2,
      minZoom: 1,
      maxZoom: 10,
      worldCopyJump: true,
      scrollWheelZoom: false,
    });

    const tiles = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
      attribution: '&copy; OpenStreetMap contributors',
      maxZoom: 18,
      className: 'sg-osm-tiles',
    });
    tiles.on('tileerror', () => setTileError(true));
    tiles.addTo(map);

    const layer = L.layerGroup().addTo(map);
    mapRef.current = map;
    layerRef.current = layer;

    const timer = setTimeout(() => map.invalidateSize(), 150);
    return () => {
      clearTimeout(timer);
      map.remove();
      mapRef.current = null;
      layerRef.current = null;
      markersRef.current.clear();
    };
  }, []);

  useEffect(() => {
    const layer = layerRef.current;
    if (!layer) return;
    layer.clearLayers();
    markersRef.current.clear();

    for (const p of points) {
      const color =
        p.severity === 'High' ? '#DC2626' : p.severity === 'Medium' ? '#D97706' : '#0F4C81';
      const radius = Math.max(6, Math.min(20, 5 + (p.score / 100) * 14));
      const isLivePulse = Boolean(highlightedIds?.has(p.id));

      // Outer translucent halo to create heatmap density visual
      L.circleMarker([p.lat, p.lon], {
        radius: radius + 7,
        stroke: false,
        fillColor: color,
        fillOpacity: isLivePulse ? 0.28 : 0.16,
        interactive: false,
      }).addTo(layer);

      // Animated pulse ring strictly on newly streamed live SSE events
      if (isLivePulse) {
        const icon = L.divIcon({
          className: '',
          html: `<div class="sg-live-ring" style="color:${color}"></div>`,
          iconSize: [22, 22],
          iconAnchor: [11, 11],
        });
        L.marker([p.lat, p.lon], { icon, interactive: false }).addTo(layer);
      }

      // Interactive core marker
      const marker = L.circleMarker([p.lat, p.lon], {
        radius: Math.max(5, radius * 0.55),
        color: '#FFFFFF',
        weight: isLivePulse ? 2 : 1.5,
        fillColor: color,
        fillOpacity: 0.9,
      });

      const popupEl = document.createElement('div');
      popupEl.style.fontFamily = 'DM Sans, sans-serif';
      popupEl.style.fontSize = '12px';
      popupEl.style.minWidth = '195px';

      const title = document.createElement('div');
      title.style.fontFamily = 'JetBrains Mono, monospace';
      title.style.fontWeight = '600';
      title.style.wordBreak = 'break-all';
      title.textContent = p.value;

      const meta = document.createElement('div');
      meta.style.color = '#475569';
      meta.style.marginTop = '4px';
      meta.textContent = `${p.city ? `${p.city}, ` : ''}${p.country} · ${p.category} · ${p.score}/100 (${p.severity})${p.isDemo ? ' · DEMO' : ''}`;

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'View indicator details';
      btn.style.marginTop = '8px';
      btn.style.color = '#0F4C81';
      btn.style.fontWeight = '600';
      btn.style.cursor = 'pointer';
      btn.style.background = 'none';
      btn.style.border = 'none';
      btn.style.padding = '0';
      btn.addEventListener('click', () => onSelectIndicator(p.id));

      popupEl.append(title, meta, btn);
      marker.bindPopup(popupEl);
      marker.addTo(layer);
      markersRef.current.set(p.id, marker);
    }
  }, [points, onSelectIndicator, highlightedIds]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map || !focusPoint) return;
    map.flyTo([focusPoint.lat, focusPoint.lon], Math.max(map.getZoom(), 4), {
      duration: 0.6,
    });
    const marker = markersRef.current.get(focusPoint.id);
    if (marker) {
      setTimeout(() => marker.openPopup(), 450);
    }
  }, [focusPoint]);

  return (
    <div className="relative">
      <div
        ref={containerRef}
        data-testid="geo-heatmap"
        className={`w-full ${heightClass} rounded-lg border border-slate-200 overflow-hidden`}
        aria-label="Geographic threat distribution heatmap"
      />
      {tileError && (
        <div className="mt-2 text-xs text-slate-600">
          Map basemap tiles could not be loaded in this environment; interactive indicator coordinates are still plotted.
        </div>
      )}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#DC2626]" aria-hidden="true" />
            High (&ge;70)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#D97706]" aria-hidden="true" />
            Medium (50–69)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#0F4C81]" aria-hidden="true" />
            Low (&lt;50)
          </span>
        </div>
        <span className="tabular-nums text-slate-500">{points.length} geolocated indicators</span>
      </div>
    </div>
  );
}
