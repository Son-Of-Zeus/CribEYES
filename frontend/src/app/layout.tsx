import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'CRIBEyes - Cyber Incident Response',
  description: 'Autonomous cyber incident response tool for the Barclays HACK-O-HIRE-2026',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased bg-slate-950 text-gray-100 font-mono">
        {children}
      </body>
    </html>
  );
}
