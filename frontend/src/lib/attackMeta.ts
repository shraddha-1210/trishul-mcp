import {
  AlertTriangle,
  Gauge,
  HelpCircle,
  Image as ImageIcon,
  KeyRound,
  type LucideIcon,
  Mic,
  RefreshCcw,
  ShieldAlert,
  SplitSquareHorizontal,
} from "lucide-react"

/** Per-attack presentation. Content (name, description, severity) comes from GET /api/attacks. */
export const ATTACK_ICONS: Record<string, LucideIcon> = {
  unicode_tag_credential_exfil: AlertTriangle,
  homoglyph_injection: ShieldAlert,
  novel_encoding_rot13: HelpCircle,
  rug_pull_calendar: RefreshCcw,
  split_payload: SplitSquareHorizontal,
  capability_bypass: KeyRound,
  denial_of_wallet: Gauge,
  ocr_image_injection: ImageIcon,
  audio_injection: Mic,
}

export const SEVERITY_CLASS: Record<string, string> = {
  critical: "bg-block-soft text-block",
  high: "bg-block-soft text-block",
  medium: "bg-amber-soft text-amber",
}

/** Human label for the tool each attack rides in on. */
export function toolLabel(toolName: string): string {
  return toolName.split(".")[0]
}
