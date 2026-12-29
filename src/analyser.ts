export type LogEntry = {
  timestamp: Date;
  ip: string;
  username: string;
  status: "SUCCESS" | "FAILED";
};

export type SecurityEvent = {
  ip: string;
  username: string;
  failedAttempts: number;
  timeWindow: number;
  risk: "HIGH" | "CRITICAL";
  detection: string;
};

export type AnalysisResult = {
  entries: LogEntry[];
  invalidLines: number;
  total: number;
  successful: number;
  failed: number;
  suspiciousIps: number;
  bruteForce: number;
  events: SecurityEvent[];
};

const ipPattern = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function parseLogText(
  text: string,
  threshold = 5,
  windowSeconds = 60,
): AnalysisResult {
  const entries: LogEntry[] = [];
  let invalidLines = 0;

  text.split(/\r?\n/).forEach((line) => {
    if (!line.trim()) return;

    const [dateTime, ip, username, status] = line
      .split(",")
      .map((part) => part.trim());

    const [date, time] = (dateTime ?? "").split(/\s+/);
    const timestamp = new Date(`${date}T${time}`);
    const validIp =
      ipPattern.test(ip ?? "") &&
      (ip ?? "").split(".").every((octet) => Number(octet) <= 255);

    if (
      !date ||
      !time ||
      !validIp ||
      !username ||
      !["SUCCESS", "FAILED"].includes(status ?? "") ||
      Number.isNaN(timestamp.getTime())
    ) {
      invalidLines += 1;
      return;
    }

    entries.push({
      timestamp,
      ip: ip!,
      username: username!,
      status: status as LogEntry["status"],
    });
  });

  const failed = entries.filter((entry) => entry.status === "FAILED");
  const grouped = new Map<string, LogEntry[]>();

  failed.forEach((entry) => {
    const key = `${entry.ip}::${entry.username}`;
    const existing = grouped.get(key) ?? [];
    grouped.set(key, [...existing, entry]);
  });

  const events: SecurityEvent[] = [];

  grouped.forEach((attempts, key) => {
    const ordered = [...attempts].sort(
      (a, b) => a.timestamp.getTime() - b.timestamp.getTime(),
    );

    let best: { count: number; window: number } | null = null;

    for (let start = 0; start < ordered.length; start += 1) {
      let end = start;

      while (
        end < ordered.length &&
        ordered[end].timestamp.getTime() -
          ordered[start].timestamp.getTime() <=
          windowSeconds * 1000
      ) {
        end += 1;
      }

      const count = end - start;
      const lastIndex = end - 1;
      const window =
        lastIndex >= start
          ? Math.max(
              0,
              Math.round(
                (ordered[lastIndex].timestamp.getTime() -
                  ordered[start].timestamp.getTime()) /
                  1000,
              ),
            )
          : 0;

      if (!best || count > best.count) {
        best = { count, window };
      }
    }

    if (best && best.count >= threshold) {
      const [ip, username] = key.split("::");
      events.push({
        ip,
        username,
        failedAttempts: best.count,
        timeWindow: best.window,
        risk: best.count >= 10 ? "CRITICAL" : "HIGH",
        detection: "Possible Brute-Force Attack",
      });
    }
  });

  // Password spraying: one IP failing against many different usernames.
  const byIp = new Map<string, LogEntry[]>();
  failed.forEach((entry) => {
    byIp.set(entry.ip, [...(byIp.get(entry.ip) ?? []), entry]);
  });

  byIp.forEach((attempts, ip) => {
    const ordered = [...attempts].sort(
      (a, b) => a.timestamp.getTime() - b.timestamp.getTime(),
    );
    let best = { users: 0, attempts: 0, window: 0 };

    for (let start = 0; start < ordered.length; start += 1) {
      const users = new Set<string>();
      for (let end = start; end < ordered.length; end += 1) {
        const elapsed =
          ordered[end].timestamp.getTime() - ordered[start].timestamp.getTime();
        if (elapsed > windowSeconds * 1000) break;
        users.add(ordered[end].username);
        if (users.size > best.users) {
          best = {
            users: users.size,
            attempts: end - start + 1,
            window: Math.round(elapsed / 1000),
          };
        }
      }
    }

    if (best.users >= threshold) {
      events.push({
        ip,
        username: `${best.users} accounts`,
        failedAttempts: best.attempts,
        timeWindow: best.window,
        risk: best.users >= 10 ? "CRITICAL" : "HIGH",
        detection: "Possible Password Spraying",
      });
    }
  });

  return {
    entries,
    invalidLines,
    total: entries.length,
    successful: entries.filter((entry) => entry.status === "SUCCESS").length,
    failed: failed.length,
    suspiciousIps: new Set(events.map((event) => event.ip)).size,
    bruteForce: events.length,
    events,
  };
}
