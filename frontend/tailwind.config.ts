import type { Config } from "tailwindcss";
import animate from "tailwindcss-animate";

const config: Config = {
  darkMode: ["class"],
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#050708",
        panel: "#101414",
        line: "#303735",
        cyanx: "#00D9FF",
        rosex: "#FF4A17",
        amberx: "#FF8A00"
      },
      boxShadow: {
        glow: "0 0 48px rgba(0,217,255,.20)"
      }
    }
  },
  plugins: [animate]
};

export default config;
