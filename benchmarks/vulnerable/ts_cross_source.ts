import { runShell } from "./ts_cross_sink";

export function handleTask(command: string): void {
  runShell(command);
}
