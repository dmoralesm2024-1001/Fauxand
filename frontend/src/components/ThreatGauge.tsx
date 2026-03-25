interface ThreatGaugeProps {
  score: number
  threatType: string
  size?: number
}

function gaugeColor(score: number): string {
  if (score >= 80) return '#ff4545'
  if (score >= 60) return '#ff7c2a'
  if (score >= 40) return '#f5c42a'
  return '#2ecc71'
}

function gaugeLabel(score: number): string {
  if (score >= 80) return 'Crítico'
  if (score >= 60) return 'Alto'
  if (score >= 40) return 'Medio'
  if (score >= 20) return 'Bajo'
  return 'Mínimo'
}

export default function ThreatGauge({ score, threatType, size = 120 }: ThreatGaugeProps) {
  const clamped = Math.min(Math.max(Math.round(score), 0), 100)
  const color = gaugeColor(clamped)
  const label = gaugeLabel(clamped)

  // SVG semicircle: radius=50, center=(60,65)
  // Path traces upper half from left to right
  const r = 50
  const cx = 60
  const cy = 65
  const circumference = Math.PI * r // half-circle arc length ≈ 157.08
  const arcLength = circumference * (clamped / 100)

  // Track arc: from (10,65) to (110,65) going up
  const trackD = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`

  return (
    <div className="flex flex-col items-center" style={{ width: size }}>
      <svg
        viewBox="0 0 120 72"
        width={size}
        height={size * 0.6}
      >
        {/* Track (background arc) */}
        <path
          d={trackD}
          fill="none"
          stroke="#131d2e"
          strokeWidth={10}
          strokeLinecap="round"
        />
        {/* Value arc — sin transform, el path ya empieza en el extremo izquierdo */}
        <path
          d={trackD}
          fill="none"
          stroke={color}
          strokeWidth={10}
          strokeLinecap="round"
          strokeDasharray={`${arcLength} ${circumference}`}
          style={{ filter: `drop-shadow(0 0 4px ${color}80)` }}
        />
        {/* Score number — centrado en el interior del arco */}
        <text
          x={cx}
          y={cy - 14}
          textAnchor="middle"
          fill={color}
          fontSize="22"
          fontWeight="bold"
          fontFamily="monospace"
        >
          {clamped}
        </text>
        {/* /100 justo debajo del número */}
        <text
          x={cx}
          y={cy - 2}
          textAnchor="middle"
          fill="#8899b8"
          fontSize="9"
          fontFamily="sans-serif"
        >
          /100
        </text>
      </svg>
      {/* Label y tipo debajo del SVG, con espacio propio */}
      <div className="text-center" style={{ marginTop: 4 }}>
        <p className="text-xs font-bold" style={{ color }}>{label}</p>
        <p className="text-xs text-ink-muted capitalize">{threatType}</p>
      </div>
    </div>
  )
}
