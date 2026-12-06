import { useEffect, useRef } from 'react';
import {
  Chart,
  registerables,
  type ChartConfiguration,
  type ChartType,
} from 'chart.js';

Chart.register(...registerables);

interface ChartJsCanvasProps<T extends ChartType = ChartType> {
  config: ChartConfiguration<T>;
  height?: number;
  testId?: string;
  ariaLabel: string;
}

export function ChartJsCanvas<T extends ChartType = ChartType>({
  config,
  height = 240,
  testId,
  ariaLabel,
}: ChartJsCanvasProps<T>) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const chartRef = useRef<Chart | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    if (chartRef.current) {
      chartRef.current.destroy();
    }

    const mergedConfig = {
      ...config,
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 180 },
        ...(config.options ?? {}),
      },
    } as ChartConfiguration;

    chartRef.current = new Chart(canvas, mergedConfig);

    return () => {
      chartRef.current?.destroy();
      chartRef.current = null;
    };
  }, [config]);

  return (
    <div style={{ height }} className="relative w-full">
      <canvas
        ref={canvasRef}
        data-testid={testId}
        aria-label={ariaLabel}
        role="img"
      />
    </div>
  );
}
