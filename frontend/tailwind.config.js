export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        surface: {
          bg:        '#080b14',
          panel:     '#0e1320',
          secondary: '#131d2e',
          border:    '#1e2d42',
        },
        ink: {
          primary:   '#e0e8f5',
          secondary: '#8899b8',
          muted:     '#44566e',
        },
        accent: {
          blue:   '#4db3ff',
          green:  '#2ecc71',
          red:    '#ff4545',
          orange: '#ff7c2a',
          yellow: '#f5c42a',
          purple: '#b47aff',
          cyan:   '#00d4c8',
        },
      },
      boxShadow: {
        'glow-red':    '0 0 18px rgba(255, 69, 69, 0.4)',
        'glow-orange': '0 0 18px rgba(255, 124, 42, 0.4)',
        'glow-cyan':   '0 0 18px rgba(0, 212, 200, 0.4)',
        'glow-blue':   '0 0 18px rgba(77, 179, 255, 0.4)',
        'glow-green':  '0 0 18px rgba(46, 204, 113, 0.4)',
      },
    },
  },
  plugins: [],
}
