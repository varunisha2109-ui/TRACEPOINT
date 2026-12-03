/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        tp: {
          bg: "#F5F7FA",
          surface: "#FFFFFF",
          secondary: "#F8FAFC",
          elevated: "#F1F5F9",
          blue: "#2563EB",
          blue2: "#3B82F6",
          info: "#0891B2",
          border: "#E2E8F0",
          text: "#172033",
          muted: "#64748B",
          subtle: "#94A3B8",
          critical: "#DC2626",
          warning: "#D97706",
          success: "#16A34A",
        },
      },
      fontFamily: {
        sans: ['"Inter"', '"IBM Plex Sans"', "system-ui", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};
