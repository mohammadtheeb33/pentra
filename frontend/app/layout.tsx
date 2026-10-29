import type { Metadata } from "next";
import "./globals.css";
import "./console.css";
import "./control.css";
import "./workspace.css";
import { Providers } from "@/components/providers";

export const metadata: Metadata = {
  title: "ADIS | Security Operations",
  description: "Adaptive Digital Immune System operator console",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
