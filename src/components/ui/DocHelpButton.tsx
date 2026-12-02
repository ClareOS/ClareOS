import { HelpCircle } from 'lucide-react';
import { Button } from './Button';

export function DocHelpButton({
  label = 'Guide',
  onClick,
}: {
  label?: string;
  onClick?: () => void;
}) {
  if (!onClick) return null;
  return (
    <Button variant="outline" size="md" onClick={onClick}>
      <HelpCircle className="w-3.5 h-3.5 text-zinc-500 dark:text-zinc-400 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </Button>
  );
}
