import { LiveOperations } from "@/components/live-operations";

export default async function OperationDetail({ params }: { params: Promise<{ jobId: string }> }) {
  const { jobId } = await params;
  return <LiveOperations jobId={jobId} />;
}
