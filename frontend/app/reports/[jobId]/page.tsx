import { ReportDetailClient } from "@/components/report-detail";

export default async function ReportDetailPage({ params }: { params: Promise<{ jobId: string }> }) {
  const { jobId } = await params;
  return <ReportDetailClient jobId={jobId} />;
}
