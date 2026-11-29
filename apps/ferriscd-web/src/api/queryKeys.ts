export const queryKeys = {
  applications: () => ["applications"] as const,
  application: (namespace: string, name: string) =>
    ["application", namespace, name] as const,
  resources: (namespace: string, name: string) =>
    ["application-resources", namespace, name] as const,
  diff: (namespace: string, name: string) =>
    ["application-diff", namespace, name] as const,
  events: (namespace: string, name: string) =>
    ["application-events", namespace, name] as const,
  projects: () => ["projects"] as const,
  clusters: () => ["clusters"] as const,
};
