import { formatLabel } from "./ts_cross_sink";

export function renderTask(command: string): string {
  return formatLabel(command);
}
