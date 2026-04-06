import pandas as pd


def main(apache):
    # Entry point: run the analyzer and keep the return value in case caller needs it.
    results = count_field_frequencies(apache)


def _field_stats(df, valid_col, value_col, require_non_empty):
    # One tiny helper so we do not copy/paste the same filter/count/freq code 13 times.
    if require_non_empty:
        # For string-ish fields, ignore blanks and nulls.
        valid_values = df.loc[
            (df[valid_col]) & (df[value_col].notna()) & (df[value_col] != ""),
            value_col
            ].tolist()
    else:
        # For numeric-ish fields, valid flag is enough.
        valid_values = df.loc[df[valid_col], value_col].tolist()

    # Sum booleans -> how many valid rows for this field.
    n_valid = int(df[valid_col].sum())
    # Frequency map like {"GET": 10, "POST": 3}.
    value_freq = pd.Series(valid_values).value_counts(dropna=False).to_dict()
    return n_valid, valid_values, value_freq


def _line_stats(df):
    # Same idea as _field_stats, but line validity has no separate value column.
    n_valid_lines = int(df["line_is_valid"].sum())
    valid_lines = df.loc[df["line_is_valid"]].index.tolist()
    line_is_valid_freq = df["line_is_valid"].value_counts(dropna=False).to_dict()
    return n_valid_lines, valid_lines, line_is_valid_freq


def count_field_frequencies(apache):
    # Turn list[dict] into a table so pandas can do the heavy lifting.
    df = pd.DataFrame(apache)

    # Per-field validity count + valid values list + frequency dictionary.
    n_valid_ips, valid_ips, ip_freq = _field_stats(df, "ip_is_valid", "ip", True)
    n_valid_lognames, valid_lognames, logname_freq = _field_stats(
        df, "logname_is_valid", "logname", True
    )
    n_valid_users, valid_users, user_freq = _field_stats(df, "user_is_valid", "user", True)
    n_valid_timestamps, valid_timestamps, timestamp_freq = _field_stats(
        df, "timestamp_is_valid", "timestamp", False
    )
    n_valid_timezones, valid_timezones, timezone_freq = _field_stats(
        df, "timezone_is_valid", "timezone", False
    )
    n_valid_methods, valid_methods, method_freq = _field_stats(
        df, "method_is_valid", "method", True
    )
    n_valid_paths, valid_paths, path_freq = _field_stats(df, "path_is_valid", "path", True)
    n_valid_protocols, valid_protocols, protocol_freq = _field_stats(
        df, "protocol_is_valid", "protocol", True
    )
    n_valid_status_codes, valid_status_codes, status_code_freq = _field_stats(
        df, "status_code_is_valid", "status_code", False
    )
    n_valid_response_sizes, valid_response_sizes, response_size_freq = _field_stats(
        df, "response_size_is_valid", "response_size", False
    )
    n_valid_referers, valid_referers, referer_freq = _field_stats(
        df, "referer_is_valid", "referer", True
    )
    n_valid_user_agents, valid_user_agents, user_agent_freq = _field_stats(
        df, "user_agent_is_valid", "user_agent", True
    )
    n_valid_response_times, valid_response_times, response_time_freq = _field_stats(
        df, "response_time_is_valid", "response_time", False
    )
    n_valid_lines, valid_lines, line_is_valid_freq = _line_stats(df)

    # Keep return shape explicit so callers can rely on stable keys.
    return {
        "n_valid_ips": n_valid_ips,
        "valid_ips": valid_ips,
        "n_valid_lognames": n_valid_lognames,
        "valid_lognames": valid_lognames,
        "n_valid_users": n_valid_users,
        "valid_users": valid_users,
        "n_valid_timestamps": n_valid_timestamps,
        "valid_timestamps": valid_timestamps,
        "n_valid_timezones": n_valid_timezones,
        "valid_timezones": valid_timezones,
        "n_valid_methods": n_valid_methods,
        "valid_methods": valid_methods,
        "n_valid_paths": n_valid_paths,
        "valid_paths": valid_paths,
        "n_valid_protocols": n_valid_protocols,
        "valid_protocols": valid_protocols,
        "n_valid_status_codes": n_valid_status_codes,
        "valid_status_codes": valid_status_codes,
        "n_valid_response_sizes": n_valid_response_sizes,
        "valid_response_sizes": valid_response_sizes,
        "n_valid_referers": n_valid_referers,
        "valid_referers": valid_referers,
        "n_valid_user_agents": n_valid_user_agents,
        "valid_user_agents": valid_user_agents,
        "n_valid_response_times": n_valid_response_times,
        "valid_response_times": valid_response_times,
        "n_valid_lines": n_valid_lines,
        "valid_lines": valid_lines,
        "ip_freq": ip_freq,
        "logname_freq": logname_freq,
        "user_freq": user_freq,
        "timestamp_freq": timestamp_freq,
        "timezone_freq": timezone_freq,
        "method_freq": method_freq,
        "path_freq": path_freq,
        "protocol_freq": protocol_freq,
        "status_code_freq": status_code_freq,
        "response_size_freq": response_size_freq,
        "referer_freq": referer_freq,
        "user_agent_freq": user_agent_freq,
        "response_time_freq": response_time_freq,
        "line_is_valid_freq": line_is_valid_freq,
    }


def find_suspicious_activity(apache):
    # Same first step: put logs in a DataFrame.
    df = pd.DataFrame(apache)

    # Work only with valid parsed lines and real IP rows.
    valid_df = df.loc[df["line_is_valid"]].copy()
    valid_df = valid_df.loc[valid_df["ip"].notna() & (valid_df["ip"] != "")].copy()

    if valid_df.empty:
        return {
            "n_alerts": 0,
            "n_ips_flagged": 0,
            "alerts_by_type": {},
            "alerts": [],
        }

    # Make sure numeric/date checks are safe.
    valid_df["status_code_num"] = pd.to_numeric(valid_df["status_code"], errors="coerce")
    valid_df["response_time_num"] = pd.to_numeric(valid_df["response_time"], errors="coerce")
    valid_df["timestamp_dt"] = pd.to_datetime(
        valid_df["timestamp"],
        format="%d/%b/%Y:%H:%M:%S",
        errors="coerce",
    )
    path_lower = valid_df["path"].astype(str).str.lower()

    alerts = []

    # Rule 1: request bursts per IP per minute (usually bots or scripts going wild).
    burst_df = valid_df.loc[valid_df["timestamp_dt"].notna(), ["ip", "timestamp_dt"]].copy()
    if not burst_df.empty:
        burst_df["minute"] = burst_df["timestamp_dt"].dt.floor("min")
        burst_counts = burst_df.groupby(["ip", "minute"]).size().reset_index(name="request_count")
        burst_hits = burst_counts.loc[burst_counts["request_count"] >= 40]
        for row in burst_hits.to_dict("records"):
            request_count = int(row["request_count"])
            alerts.append({
                "type": "request_burst",
                "severity": "medium",
                "ip": row["ip"],
                "count": request_count,
                "details": f"{request_count} requests in one minute at {row['minute']}",
            })

    # Rule 2: repeated login/auth failures from one IP.
    login_mask = valid_df["path"].astype(str).str.contains(
        r"(?:login|signin|auth)",
        case=False,
        regex=True,
        na=False,
    )
    auth_fail_mask = valid_df["status_code_num"].isin([401, 403])
    auth_fail_counts = valid_df.loc[login_mask & auth_fail_mask].groupby("ip").size()
    auth_fail_hits = auth_fail_counts.loc[auth_fail_counts >= 10]
    for ip, count in auth_fail_hits.items():
        alerts.append({
            "type": "auth_fail_burst",
            "severity": "high",
            "ip": ip,
            "count": int(count),
            "details": f"{int(count)} failed login/auth requests",
        })

    # Rule 3: broad path scanning plus lots of 404s.
    unique_path_counts = valid_df.groupby("ip")["path"].nunique(dropna=True)
    not_found_counts = valid_df.loc[valid_df["status_code_num"] == 404].groupby("ip").size()
    scan_df = pd.concat([unique_path_counts, not_found_counts], axis=1).fillna(0)
    scan_df.columns = ["unique_paths", "not_found_count"]
    scan_hits = scan_df.loc[
        (scan_df["unique_paths"] >= 30) & (scan_df["not_found_count"] >= 20)
    ]
    for ip, row in scan_hits.iterrows():
        unique_paths = int(row["unique_paths"])
        not_found_count = int(row["not_found_count"])
        alerts.append({
            "type": "path_scanning",
            "severity": "high",
            "ip": ip,
            "count": unique_paths,
            "details": f"{unique_paths} unique paths with {not_found_count} 404 responses",
        })

    # Rule 4: probing for sensitive admin/config paths.
    sensitive_mask = (
        path_lower.str.contains("/admin", regex=False)
        | path_lower.str.contains("/wp-admin", regex=False)
        | path_lower.str.contains("/.env", regex=False)
        | path_lower.str.contains("/phpmyadmin", regex=False)
        | path_lower.str.contains("/etc/passwd", regex=False)
        | path_lower.str.contains("/config", regex=False)
        | path_lower.str.contains("/backup", regex=False)
    )
    sensitive_counts = valid_df.loc[sensitive_mask].groupby("ip").size()
    sensitive_hits = sensitive_counts.loc[sensitive_counts >= 3]
    for ip, count in sensitive_hits.items():
        alerts.append({
            "type": "sensitive_path_probe",
            "severity": "high",
            "ip": ip,
            "count": int(count),
            "details": f"{int(count)} sensitive path probes",
        })

    # Rule 5: uncommon methods that are often suspicious in normal web traffic.
    weird_method_mask = valid_df["method"].isin(["TRACE", "CONNECT"])
    weird_method_counts = valid_df.loc[weird_method_mask].groupby("ip").size()
    for ip, count in weird_method_counts.items():
        alerts.append({
            "type": "suspicious_method",
            "severity": "medium",
            "ip": ip,
            "count": int(count),
            "details": f"{int(count)} TRACE/CONNECT requests",
        })

    # Rule 6: obvious attack strings in path (traversal, SQLi-ish, XSS-ish).
    attack_pattern = r"(?:\.\./|%2e%2e|union select|<script>|or 1=1|%27)"
    attack_mask = path_lower.str.contains(attack_pattern, case=False, regex=True, na=False)
    attack_counts = valid_df.loc[attack_mask].groupby("ip").size()
    for ip, count in attack_counts.items():
        alerts.append({
            "type": "payload_probe",
            "severity": "high",
            "ip": ip,
            "count": int(count),
            "details": f"{int(count)} requests with suspicious payload patterns",
        })

    # Rule 7: many very slow requests from one IP.
    slow_counts = valid_df.loc[valid_df["response_time_num"] >= 5000].groupby("ip").size()
    slow_hits = slow_counts.loc[slow_counts >= 5]
    for ip, count in slow_hits.items():
        alerts.append({
            "type": "slow_request_abuse",
            "severity": "medium",
            "ip": ip,
            "count": int(count),
            "details": f"{int(count)} requests with response_time >= 5000ms",
        })

    alerts_by_type = pd.Series([alert["type"] for alert in alerts]).value_counts().to_dict()
    flagged_ips = sorted({alert["ip"] for alert in alerts})

    return {
        "n_alerts": int(len(alerts)),
        "n_ips_flagged": int(len(flagged_ips)),
        "alerts_by_type": alerts_by_type,
        "alerts": alerts,
    }
