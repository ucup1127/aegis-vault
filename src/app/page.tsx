import { LoginGate } from "@/components/LoginGate";

interface HomePageProps {
  searchParams: Promise<{ demo?: string | string[] }>;
}

export default async function HomePage({ searchParams }: HomePageProps) {
  const resolvedParams = await searchParams;
  const demoParam = Array.isArray(resolvedParams.demo)
    ? resolvedParams.demo[0]
    : resolvedParams.demo;

  const initialDemoMode =
    demoParam === "1" ||
    demoParam === "true" ||
    process.env.NEXT_PUBLIC_DEMO_MODE === "true";

  return <LoginGate initialDemoMode={initialDemoMode} />;
}