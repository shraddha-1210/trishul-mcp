import { FileQuestion } from "lucide-react"
import { Link } from "react-router-dom"

import { PageHeader } from "@/components/PageHeader"
import { Card } from "@/components/ui/card"

export function NotFoundPage() {
  return (
    <>
      <PageHeader title="Page not found" />
      <Card className="items-center gap-3 px-6 py-20 text-center shadow-md">
        <div className="flex size-11 items-center justify-center rounded-xl bg-surface-2 text-muted-foreground">
          <FileQuestion className="size-5" strokeWidth={1.75} />
        </div>
        <p className="text-base font-medium">This route does not exist.</p>
        <Link to="/" className="mt-2 text-sm font-medium text-brand-text hover:underline">
          Back to the dashboard
        </Link>
      </Card>
    </>
  )
}
