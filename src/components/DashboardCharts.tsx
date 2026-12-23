import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Filler,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
} from 'chart.js';
import { Bar, Doughnut, Line } from 'react-chartjs-2';
import type { DashboardSummary } from '../types';

ChartJS.register(
  CategoryScale,
  LinearScale,
  BarElement,
  ArcElement,
  PointElement,
  LineElement,
  Tooltip,
  Legend,
  Filler,
);

const FONT_FAMILY = 'DM Sans, system-ui, sans-serif';

export function CategoryChart({ categories }: { categories: DashboardSummary['categories'] }) {
  const data = {
    labels: categories.map((c) => c.category),
    datasets: [
      {
        label: 'Indicators',
        data: categories.map((c) => c.count),
        backgroundColor: ['#0F4C81', '#334155', '#B91C1C', '#0369A1', '#94A3B8'],
        borderRadius: 4,
        maxBarThickness: 28,
      },
    ],
  };

  return (
    <div className="h-[220px]" data-testid="category-chart">
      <Bar
        data={data}
        options={{
          indexAxis: 'y',
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { display: false },
            tooltip: { backgroundColor: '#0F172A' },
          },
          scales: {
            x: {
              beginAtZero: true,
              ticks: { precision: 0, color: '#64748B', font: { family: FONT_FAMILY, size: 11 } },
              grid: { color: '#E2E8F0' },
            },
            y: {
              ticks: { color: '#0F172A', font: { family: FONT_FAMILY, size: 12, weight: 'bold' } },
              grid: { display: false },
            },
          },
        }}
      />
    </div>
  );
}

export function SeverityChart({ severities }: { severities: DashboardSummary['severities'] }) {
  const data = {
    labels: severities.map((s) => `${s.severity}`),
    datasets: [
      {
        data: severities.map((s) => s.count),
        backgroundColor: ['#DC2626', '#D97706', '#16A34A'],
        borderWidth: 2,
        borderColor: '#FFFFFF',
      },
    ],
  };

  return (
    <div className="h-[220px]" data-testid="severity-chart">
      <Doughnut
        data={data}
        options={{
          responsive: true,
          maintainAspectRatio: false,
          cutout: '64%',
          plugins: {
            legend: {
              position: 'bottom',
              labels: { color: '#334155', font: { family: FONT_FAMILY, size: 12 }, boxWidth: 12, padding: 14 },
            },
            tooltip: { backgroundColor: '#0F172A' },
          },
        }}
      />
    </div>
  );
}

export function TimelineChart({ timeline }: { timeline: DashboardSummary['timeline'] }) {
  const data = {
    labels: timeline.map((t) => t.bucket),
    datasets: [
      {
        label: 'All indicators',
        data: timeline.map((t) => t.total),
        borderColor: '#0F4C81',
        backgroundColor: 'rgba(15, 76, 129, 0.12)',
        fill: true,
        tension: 0.3,
        pointRadius: 3,
      },
      {
        label: 'High severity (>=70)',
        data: timeline.map((t) => t.high),
        borderColor: '#DC2626',
        backgroundColor: 'rgba(220, 38, 38, 0.08)',
        fill: false,
        tension: 0.3,
        pointRadius: 3,
      },
    ],
  };

  return (
    <div className="h-[220px]" data-testid="timeline-chart">
      <Line
        data={data}
        options={{
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: 'bottom',
              labels: { color: '#334155', font: { family: FONT_FAMILY, size: 12 }, boxWidth: 12 },
            },
            tooltip: { backgroundColor: '#0F172A' },
          },
          scales: {
            x: {
              ticks: { color: '#64748B', font: { family: FONT_FAMILY, size: 11 } },
              grid: { display: false },
            },
            y: {
              beginAtZero: true,
              ticks: { precision: 0, color: '#64748B', font: { family: FONT_FAMILY, size: 11 } },
              grid: { color: '#E2E8F0' },
            },
          },
        }}
      />
    </div>
  );
}
