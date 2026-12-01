import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Camera,
  Check,
  Clock,
  Code,
  Cpu,
  Copy,
  Download,
  FileText,
  Image as ImageIcon,
  Link2,
  QrCode,
  RefreshCw,
  Upload,
  ExternalLink,
  Gauge,
  Github,
  Heart,
  Info,
  Laptop,
  List,
  Loader2,
  Lock,
  Menu,
  Monitor,
  Moon,
  Network,
  Power,
  Save,
  Server,
  Settings,
  Settings2,
  Shield,
  ShieldCheck,
  Signal,
  SlidersHorizontal,
  Star,
  Sun,
  Terminal,
  Trash2,
  Zap,
  type LucideIcon,
} from 'lucide-react'

const ICONS: Record<string, LucideIcon> = {
  'fa-bars': Menu,
  'fa-shield-halved': ShieldCheck,
  'fa-gauge-high': Gauge,
  'fa-gear': Settings,
  'fa-cog': Settings2,
  'fa-terminal': Terminal,
  'fa-download': Download,
  'fa-circle-info': Info,
  'fa-server': Server,
  'fa-power-off': Power,
  'fa-clock': Clock,
  'fa-arrow-up': ArrowUp,
  'fa-arrow-down': ArrowDown,
  'fa-signal': Signal,
  'fa-sliders': SlidersHorizontal,
  'fa-shield': Shield,
  'fa-network-wired': Network,
  'fa-list': List,
  'fa-save': Save,
  'fa-trash': Trash2,
  'fa-spinner': Loader2,
  'fa-check': Check,
  'fa-copy': Copy,
  'fa-file': FileText,
  'fa-image': ImageIcon,
  'fa-link': Link2,
  'fa-qrcode': QrCode,
  'fa-upload': Upload,
  'fa-camera': Camera,
  'fa-rotate': RefreshCw,
  'fa-external-link-alt': ExternalLink,
  'fa-desktop': Monitor,
  'fa-windows': Monitor,
  'fa-linux': Terminal,
  'fa-apple': Laptop,
  'fa-github': Github,
  'fa-star': Star,
  'fa-lock': Lock,
  'fa-bolt': Zap,
  'fa-microchip': Cpu,
  'fa-code': Code,
  'fa-heart': Heart,
  'fa-exclamation-triangle': AlertTriangle,
  'fa-sun': Sun,
  'fa-moon': Moon,
}

interface IconProps {
  name: string
  className?: string
  spin?: boolean
}

export default function Icon({ name, className = '', spin = false }: IconProps) {
  const Component = ICONS[name] ?? Info
  return (
    <Component
      aria-hidden="true"
      className={`${spin ? 'animate-spin ' : ''}${className}`}
      strokeWidth={2}
    />
  )
}
