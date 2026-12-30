export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function asRecord(value: unknown): Record<string, unknown> | null {
  return isRecord(value) ? value : null;
}

export function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

export function toStringList(value: unknown): string[] {
  if (typeof value === "string") {
    return [value];
  }
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === "string");
  }
  return [];
}

export function toNumber(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string" && /^-?\d+$/.test(value.trim())) {
    return Number(value.trim());
  }
  return null;
}

export function clip(value: string, max = 180): string {
  if (value.length <= max) {
    return value;
  }
  return value.slice(0, max - 3) + "...";
}

/** Case-insensitive key lookup for policy documents. */
export function getKeyCI(
  record: Record<string, unknown>,
  key: string,
): unknown {
  const wanted = key.toLowerCase();
  for (const [name, value] of Object.entries(record)) {
    if (name.toLowerCase() === wanted) {
      return value;
    }
  }
  return undefined;
}
