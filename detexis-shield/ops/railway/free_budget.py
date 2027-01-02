"""Read Railway usage via stdin. No tokens, provider writes or paid upgrades."""
from datetime import datetime, timezone
import json
import math
import sys


def forecast(report, now):
    start = datetime.fromisoformat(report["billingPeriod"]["start"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(report["billingPeriod"]["end"].replace("Z", "+00:00"))
    days = (now - start).total_seconds() / 86400
    usage = float(report["currentUsageDollars"])
    if not 0 < days <= 32 or now > end or not math.isfinite(usage) or usage < 0:
        raise ValueError("Need valid current-period usage")
    estimate = usage * 31 / days
    return {"observed_days": round(days, 2), "usage_usd": round(usage, 3),
            "projected_31_day_usd": round(estimate, 2), "assumed_monthly_credit_usd": 5,
            "status": ("insufficient history" if days < 1 else "over budget" if estimate > 5
                       else "limited headroom" if estimate >= 4 else "within budget")}


if __name__ == "__main__":
    print(json.dumps(forecast(json.load(sys.stdin), datetime.now(timezone.utc)), indent=2))
