// Top-bar $100/mo AI spend meter pill (ledger D2).
// Reads models.status_get and models.usage_summary, displays "AI Off" or "$X.XX / $100",
// links to Settings -> Models & budget, and omits quietly on errors without noisy banners.
import { useEffect } from 'react';
import { z } from 'zod';
import { useLoad } from '../load.js';
import { Link, useApp } from '../ui.js';
import { formatCapMicros, formatMicros, type Tone } from './parity-ui.js';
import './parity.css';

const statusSchema = z.object({
  enabled: z.boolean(),
  key_present: z.boolean(),
  provider_over_cap: z.boolean(),
  held: z.array(z.string()),
});

const usageSchema = z.object({
  enabled: z.boolean(),
  month: z.object({
    spent_micros: z.int(),
    open_micros: z.int(),
    cap_micros: z.int(),
    remaining_micros: z.int(),
  }),
  held: z.array(z.string()),
});

const CHANGED = 'desk:model-spend';

export function refreshSpendMeter(): void {
  window.dispatchEvent(new Event(CHANGED));
}

export interface SpendMeterView {
  active: boolean;
  usedMicros: number;
  openMicros: number;
  capMicros: number;
  tone: Tone;
  text: string;
  title: string;
}

export function computeSpendMeter(
  status: z.output<typeof statusSchema>,
  usage: z.output<typeof usageSchema>
): SpendMeterView {
  const active = status.enabled && usage.enabled;
  // spent_micros already includes in-flight open_micros reservations; never add open_micros again.
  const usedMicros = usage.month.spent_micros;
  const openMicros = usage.month.open_micros;
  const capMicros = usage.month.cap_micros;
  const ratio = capMicros > 0 ? usedMicros / capMicros : 0;

  let tone: Tone = 'neutral';
  if (active) {
    if (status.provider_over_cap || status.held.length > 0 || ratio >= 0.9) tone = 'stop';
    else if (!status.key_present || ratio >= 0.7) tone = 'warn';
    else tone = 'go';
  }

  const text = active ? `${formatMicros(usedMicros)} / ${formatCapMicros(capMicros)}` : 'AI Off';
  const openNote = openMicros > 0 ? ` (${formatMicros(openMicros)} reserved in flight)` : '';
  const title = active
    ? `Monthly AI spend: ${formatMicros(usedMicros)} of ${formatCapMicros(capMicros)} cap${openNote}. Open Models & budget.`
    : 'Server AI models are off. Open Models & budget.';

  return { active, usedMicros, openMicros, capMicros, tone, text, title };
}

export function SpendMeter() {
  const { api, account } = useApp();
  const state = useLoad(
    async () => {
      const [status, usage] = await Promise.all([
        api.call('models.status_get', {}, statusSchema),
        api.call('models.usage_summary', {}, usageSchema),
      ]);
      return { status, usage };
    },
    account.id,
    { keepOnReadFailure: true }
  );

  const reload = state.reload;
  useEffect(() => {
    const whenVisible = () => {
      if (!document.hidden) reload();
    };
    window.addEventListener(CHANGED, reload);
    document.addEventListener('visibilitychange', whenVisible);
    const interval = window.setInterval(whenVisible, 60_000);
    return () => {
      window.clearInterval(interval);
      window.removeEventListener(CHANGED, reload);
      document.removeEventListener('visibilitychange', whenVisible);
    };
  }, [reload]);

  if (state.data === null) return null;

  const view = computeSpendMeter(state.data.status, state.data.usage);

  return (
    <Link
      to="/models"
      current={window.location.pathname === '/models'}
      title={view.title}
      className="spend-meter"
    >
      <span className="spend-meter-dot" data-tone={view.tone} aria-hidden="true" />
      <span>{view.text}</span>
    </Link>
  );
}
