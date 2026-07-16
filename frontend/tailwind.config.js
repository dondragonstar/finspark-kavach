/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,jsx}",
  ],
  theme: {
    extend: {
      colors: {
        kavach: {
          bg: '#0a0e1a',
          surface: '#111827',
          'surface-light': '#1f2937',
          border: '#374151',
          accent: '#06b6d4',
          'accent-dim': '#0e7490',
          text: '#f1f5f9',
          'text-muted': '#94a3b8',
          low: '#22c55e',
          medium: '#f59e0b',
          critical: '#ef4444',
          compromised: '#ef4444',
          negligent: '#f59e0b',
          malicious: '#dc2626',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
    },
  },
  plugins: [],
}
