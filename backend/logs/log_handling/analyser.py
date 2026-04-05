import pandas as pd

def main(apache):
    results = count_field_frequencies(apache)

def count_field_frequencies(apache):
    df = pd.DataFrame(apache)
    n_valid_ips = int(df["ip_is_valid"].sum())
    valid_ips = df.loc[
        (df["ip_is_valid"]) & (df["ip"].notna()) & (df["ip"] != ""),
        "ip"
        ].tolist()

    n_valid_lognames = int(df["logname_is_valid"].sum())
    valid_lognames = df.loc[
        (df["logname_is_valid"]) & (df["logname"].notna()) & (df["logname"] != ""),
        "logname"
        ].tolist()

    n_valid_users = int(df["user_is_valid"].sum())
    valid_users = df.loc[
        (df["user_is_valid"]) & (df["user"].notna()) & (df["user"] != ""),
        "user"
        ].tolist()

    n_valid_timestamps = int(df["timestamp_is_valid"].sum())
    valid_timestamps = df.loc[df["timestamp_is_valid"], "timestamp"].tolist()

    n_valid_timezones = int(df["timezone_is_valid"].sum())
    valid_timezones = df.loc[df["timezone_is_valid"], "timezone"].tolist()

    n_valid_methods = int(df["method_is_valid"].sum())
    valid_methods = df.loc[
        (df["method_is_valid"]) & (df["method"].notna()) & (df["method"] != ""),
        "method"
        ].tolist()

    n_valid_paths = int(df["path_is_valid"].sum())
    valid_paths = df.loc[
        (df["path_is_valid"]) & (df["path"].notna()) & (df["path"] != ""),
        "path"
        ].tolist()

    n_valid_protocols = int(df["protocol_is_valid"].sum())
    valid_protocols = df.loc[
        (df["protocol_is_valid"]) & (df["protocol"].notna()) & (df["protocol"] != ""),
        "protocol"
        ].tolist()

    n_valid_status_codes = int(df["status_code_is_valid"].sum())
    valid_status_codes = df.loc[df["status_code_is_valid"], "status_code"].tolist()

    n_valid_response_sizes = int(df["response_size_is_valid"].sum())
    valid_response_sizes = df.loc[df["response_size_is_valid"], "response_size"].tolist()

    n_valid_referers = int(df["referer_is_valid"].sum())
    valid_referers = df.loc[
        (df["referer_is_valid"]) & (df["referer"].notna()) & (df["referer"] != ""),
        "referer"
        ].tolist()

    n_valid_user_agents = int(df["user_agent_is_valid"].sum())
    valid_user_agents = df.loc[
        (df["user_agent_is_valid"]) & (df["user_agent"].notna()) & (df["user_agent"] != ""),
        "user_agent"
        ].tolist()

    n_valid_response_times = int(df["response_time_is_valid"].sum())
    valid_response_times = df.loc[df["response_time_is_valid"], "response_time"].tolist()

    n_valid_lines = int(df["line_is_valid"].sum())
    valid_lines = df.loc[df["line_is_valid"]].index.tolist()

    ip_freq = pd.Series(valid_ips).value_counts(dropna=False).to_dict()
    logname_freq = pd.Series(valid_lognames).value_counts(dropna=False).to_dict()
    user_freq = pd.Series(valid_users).value_counts(dropna=False).to_dict()
    timestamp_freq = pd.Series(valid_timestamps).value_counts(dropna=False).to_dict()
    timezone_freq = pd.Series(valid_timezones).value_counts(dropna=False).to_dict()
    method_freq = pd.Series(valid_methods).value_counts(dropna=False).to_dict()
    path_freq = pd.Series(valid_paths).value_counts(dropna=False).to_dict()
    protocol_freq = pd.Series(valid_protocols).value_counts(dropna=False).to_dict()
    status_code_freq = pd.Series(valid_status_codes).value_counts(dropna=False).to_dict()
    response_size_freq = pd.Series(valid_response_sizes).value_counts(dropna=False).to_dict()
    referer_freq = pd.Series(valid_referers).value_counts(dropna=False).to_dict()
    user_agent_freq = pd.Series(valid_user_agents).value_counts(dropna=False).to_dict()
    response_time_freq = pd.Series(valid_response_times).value_counts(dropna=False).to_dict()
    line_is_valid_freq = df["line_is_valid"].value_counts(dropna=False).to_dict()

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
