/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        primary: {
          50: "#eef4fb",
          100: "#d9e6f5",
          200: "#b3cdeb",
          300: "#84acdc",
          400: "#5389c9",
          500: "#336cae",
          600: "#265490",
          700: "#1e4373",
          800: "#1e3a5f",
          900: "#162c47",
          950: "#0d1b2e"
        },
        accent: {
          500: "#059669",
          600: "#047857",
          700: "#065f46"
        }
      },
      minHeight: {
        dvh: "100dvh"
      }
    }
  },
  plugins: []
};
