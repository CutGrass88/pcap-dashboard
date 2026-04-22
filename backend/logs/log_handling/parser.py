import re
from datetime import datetime

line = '86.183.222.143 - - [27/Dec/2037:12:00:00 +0530] "POST /usr/register HTTP/1.0" 500 5013 "http://www.parker-miller.org/tag/list/list/privacy/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/87.0.4280.141 Safari/537.36" 3381'

def parse_apache_log_line(apacheLine):
    logData = {} # Will hold the final parsed output
    linePattern = (
        r'^(?P<ip>\S+) (?P<logname>\S+) (?P<user>\S+) '
        r'\[(?P<date_time>[^\]]+)\] "(?P<request>[^"]*)" ' # What the apache log should look like
        r'(?P<status_code>\S+) (?P<response_size>\S+) '
        r'"(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)" '
        r'(?P<response_time>\S+)$'
    )
    matchedLine = re.match(linePattern, apacheLine)

    if matchedLine:
        rawFields = matchedLine.groupdict()
    else:
        rawFields = {
            "ip": "",
            "logname": "",
            "user": "",
            "date_time": "",
            "request": "",
            "status_code": "",
            "response_size": "",
            "referer": "",
            "user_agent": "",
            "response_time": "",
        }

    timestampValue, timezoneValue = split_date_time(rawFields["date_time"])
    methodValue, pathValue, protocolValue = split_request(rawFields["request"])

    validations = {
        "ip": (rawFields["ip"], is_valid_ip, keep_text, ""),
        "logname": (rawFields["logname"], is_valid_identity_or_dash, keep_text, ""),
        "user": (rawFields["user"], is_valid_identity_or_dash, keep_text, ""),
        "timestamp": (timestampValue, is_valid_timestamp, keep_text, ""),
        "timezone": (timezoneValue, is_valid_timezone, keep_text, ""),
        "method": (methodValue, is_valid_method, keep_text, ""),
        "path": (pathValue, is_valid_path, keep_text, ""),
        "protocol": (protocolValue, is_valid_protocol, keep_text, ""),
        "status_code": (rawFields["status_code"], is_valid_status_code, to_int, None),
        "response_size": (rawFields["response_size"], is_valid_size, convert_size, None),
        "referer": (rawFields["referer"], is_valid_referer, keep_text, ""),
        "user_agent": (rawFields["user_agent"], is_valid_user_agent, keep_text, ""),
        "response_time": (rawFields["response_time"], is_valid_response_time, to_int, None),
    }

    for fieldName, rule in validations.items():
        rawValue = rule[0]
        validator = rule[1]
        converter = rule[2]
        invalidValue = rule[3]
        apply_validation(logData, fieldName, rawValue, validator, converter, invalidValue)

    logData["line_is_valid"] = matchedLine is not None and all(
        value for key, value in logData.items() if key.endswith("_is_valid")
    )

    return logData

def apply_validation(logData, fieldName, rawValue, validator, converter, invalidValue):
    isValid = validator(rawValue)
    logData[fieldName + "_is_valid"] = isValid
    if isValid:
        logData[fieldName] = converter(rawValue)
    else:
        logData[fieldName] = invalidValue

def split_date_time(dateTimeValue):
    dateTimeParts = dateTimeValue.rsplit(" ", 1)
    if len(dateTimeParts) == 2:
        return dateTimeParts[0], dateTimeParts[1]
    return "", ""

def split_request(requestValue):
    requestPattern = re.match(r"^([A-Z]+) (\S+) (HTTP/\d\.\d)$", requestValue)
    if requestPattern:
        return requestPattern.group(1), requestPattern.group(2), requestPattern.group(3)
    return "", "", ""

def keep_text(value):
    return value

def to_int(value):
    return int(value)

def convert_size(sizeValue):
    if sizeValue == "-":
        return "-"
    return int(sizeValue)

def is_valid_ip(IP):
    octets = IP.split(".")
    if len(octets) != 4:
        return False
    for octet in octets:
        if not octet.isdigit():
            return False
        if int(octet) > 255 or int(octet) < 0:
            return False
    return True

def is_valid_identity_token(token):
    if re.fullmatch(r"[A-Za-z0-9._-]+", token):
        return True
    return False

def is_valid_identity_or_dash(token):
    if token == "-":
        return True
    return is_valid_identity_token(token)

def is_valid_timestamp(timestamp):
    try:
        datetime.strptime(timestamp, "%d/%b/%Y:%H:%M:%S")
        return True
    except ValueError:
        return False

def is_valid_timezone(timezone):
    if not re.fullmatch(r"[+-]\d{4}", timezone):
        return False

    hours = int(timezone[1:3])
    minutes = int(timezone[3:5])
    if hours > 23:
        return False
    if minutes > 59:
        return False
    return True

def is_valid_method(method):
    validMethods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"]
    if method in validMethods:
        return True
    return False

def is_valid_path(path):
    if path.startswith("/"):
        return True
    return False

def is_valid_protocol(protocol):
    if re.fullmatch(r"HTTP/\d\.\d", protocol):
        return True
    return False

def is_valid_status_code(statusCode):
    if not statusCode.isdigit():
        return False
    statusNumber = int(statusCode)
    if statusNumber < 100 or statusNumber > 599:
        return False
    return True

def is_valid_size(sizeValue):
    if sizeValue == "-":
        return True
    if sizeValue.isdigit():
        return True
    return False

def is_valid_referer(referer):
    if referer == "-":
        return True
    if referer.startswith("http://") or referer.startswith("https://"):
        return True
    return False

def is_valid_user_agent(userAgent):
    if userAgent == "-":
        return True
    if len(userAgent.strip()) > 0:
        return True
    return False

def is_valid_response_time(responseTime):
    if not responseTime.isdigit():
        return False
    if int(responseTime) < 0:
        return False
    return True

def parse_apache_file(fileObj):
    parsedLog = []

    for line in fileObj:
        if isinstance(line, bytes):
            line = line.decode("utf-8", errors="replace")
        line = line.strip()
        if line is None:
            continue
        parsedLog.append(parse_apache_log_line(line))
    
    return parsedLog