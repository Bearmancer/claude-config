// The two answers a guard gives.

export const allow = () => ({ decision: "allow" });
export const deny = (reason) => ({ decision: "deny", reason });
