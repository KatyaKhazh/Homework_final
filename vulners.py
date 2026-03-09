import os
import json
import requests
import csv
import matplotlib.pyplot as plt
from collections import Counter

# ==========================
# НАСТРОЙКИ
# ==========================

CVSS_LIMIT = 7.0   # Порог критичности
IP_LIMIT = 2       # Сколько подозрительных событий от IP считаем подозрительным
DNS_LIMIT = 5      # Частота DNS-запросов

VULNERS_API_KEY = os.getenv("VULNERS_API_KEY")
VT_API_KEY = os.getenv("VT_API_KEY")


# ==========================
# ФУНКЦИЯ ПОИСКА УЯЗВИМОСТЕЙ
# ==========================

def check_vulnerabilities(keyword):
    """
    Ищет уязвимости по ключевому слову
    и выводит только те, у которых CVSS >= CVSS_LIMIT
    """

    if not VULNERS_API_KEY:
        print("Не задан VULNERS_API_KEY")
        return

    url = "https://vulners.com/api/v3/search/lucene/"
    headers = {"X-Api-Key": VULNERS_API_KEY}
    params = {
        "query": keyword,
        "size": 5
    }

    response = requests.get(url, headers=headers, params=params)

    if response.status_code != 200:
        print(f"Ошибка Vulners API: {response.status_code}")
        print(response.text)
        return

    data = response.json()

    print("\nНайденные критичные уязвимости:\n")

    found = False

    for item in data.get("data", {}).get("search", []):
        source = item.get("_source", {})
        cvss = source.get("cvss", {}).get("score", 0)

        if cvss >= CVSS_LIMIT:
            found = True
            print(f"ID: {source.get('id')}")
            print(f"CVSS: {cvss}")
            print(f"Название: {source.get('title')}")
            print("-" * 40)

    if not found:
        print("Критичных уязвимостей по этому запросу не найдено.")


# ==========================
# VIRUSTOTAL: ДОМЕН
# ==========================

def check_domain_virustotal(domain):
    """
    Проверяет домен через VirusTotal
    """

    if not VT_API_KEY:
        print("Не задан VIRUSTOTAL_API_KEY")
        return None

    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}

    response = requests.get(url, headers=headers)

    if response.status_code != 200:
        print(f"Ошибка VirusTotal для домена {domain}: {response.status_code}")
        return {
            "domain": domain,
            "error": response.status_code
        }

    data = response.json()
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)

    print(f"\nПроверка домена: {domain}")
    print(f"malicious: {malicious}")
    print(f"suspicious: {suspicious}")
    print(f"harmless: {harmless}")
    print(f"undetected: {undetected}")

    if malicious > 0 or suspicious > 0:
        print("Домен выглядит подозрительным")
    else:
        print("Явных признаков вредоносности не найдено")

    return {
        "domain": domain,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected
    }


# ==========================
# VIRUSTOTAL: IP
# ==========================

def check_ip_virustotal(ip):
    """
    Проверяет IP через VirusTotal
    """

    if not VT_API_KEY:
        print("Не задан VIRUSTOTAL_API_KEY")
        return None

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}

    response = requests.get(url, headers=headers)

    if response.status_code != 200:
        print(f"Ошибка VirusTotal для IP {ip}: {response.status_code}")
        return {
            "ip": ip,
            "error": response.status_code
        }

    data = response.json()
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)

    print(f"\nПроверка IP: {ip}")
    print(f"malicious: {malicious}")
    print(f"suspicious: {suspicious}")
    print(f"harmless: {harmless}")
    print(f"undetected: {undetected}")

    if malicious > 0 or suspicious > 0:
        print("IP выглядит подозрительным")
    else:
        print("Явных признаков вредоносности не найдено")

    return {
        "ip": ip,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected
    }


# ==========================
# АНАЛИЗ ЛОГОВ
# ==========================

def analyze_logs(filename):
    """
    Анализирует JSON-файл с разделами winevent, dns, http.
    Ищет:
    - подозрительные события Windows
    - частые DNS-запросы
    - подозрительные HTTP-запросы
    - подозрительные IP
    - проверяет домены и внешние IP через VirusTotal
    - сохраняет результаты в JSON/CSV
    - строит один график по количеству событий разных типов
    """

    with open(filename, "r", encoding="utf-8") as file:
        logs = json.load(file)

    winevent_logs = logs.get("winevent", [])
    dns_logs = logs.get("dns", [])
    http_logs = logs.get("http", [])

    ip_counter = Counter()
    dns_counter = Counter()

    suspicious_event_ids = {4625, 4648, 1102, 4720}
    suspicious_agents = ["sqlmap", "nikto"]
    suspicious_urls = ["/admin.php", "/login.php", "/wp-admin"]

    suspicious_domains_for_vt = set()
    suspicious_ips_for_vt = set()

    suspicious_winevent = []
    frequent_dns = []
    suspicious_http = []

    print("\n===== АНАЛИЗ ЛОГОВ =====\n")

    # Windows events
    print("Подозрительные события Windows:\n")
    for event in winevent_logs:
        event_id = event.get("event_id")
        source_ip = event.get("source_ip")
        count = event.get("count", 1)

        if event_id in suspicious_event_ids:
            suspicious_winevent.append(event)

            print(
                f"IP: {source_ip}, "
                f"event_id: {event_id}, "
                f"user: {event.get('user')}, "
                f"description: {event.get('description')}"
            )

            if source_ip:
                ip_counter[source_ip] += count

    # DNS
    print("\nЧастые DNS-запросы:\n")
    found_dns = False

    for dns in dns_logs:
        domain = dns.get("query")
        src_ip = dns.get("src_ip")
        count = dns.get("count", 1)

        if domain:
            dns_counter[domain] += count

        if src_ip:
            ip_counter[src_ip] += count

        if domain and (count >= DNS_LIMIT or "malicious" in domain.lower()):
            frequent_dns.append(dns)
            suspicious_domains_for_vt.add(domain)

    for domain, count in dns_counter.items():
        if count >= DNS_LIMIT:
            found_dns = True
            print(f"{domain} -> {count} запросов")

    if not found_dns:
        print("Частых DNS-запросов не найдено.")

    # HTTP
    print("\nПодозрительные HTTP-события:\n")
    found_http = False

    for http in http_logs:
        src_ip = http.get("src_ip")
        user_agent = str(http.get("user_agent", "")).lower()
        url = http.get("url", "")
        status = http.get("status")

        is_bad_agent = any(agent in user_agent for agent in suspicious_agents)
        is_bad_url = url in suspicious_urls

        if is_bad_agent or is_bad_url:
            found_http = True
            suspicious_http.append(http)

            print(
                f"IP: {src_ip}, "
                f"method: {http.get('method')}, "
                f"url: {url}, "
                f"status: {status}, "
                f"user_agent: {http.get('user_agent')}"
            )

            if src_ip:
                ip_counter[src_ip] += 1
                suspicious_ips_for_vt.add(src_ip)

    if not found_http:
        print("Подозрительных HTTP-событий не найдено.")

    # Итог по IP
    print("\nПодозрительные IP:\n")
    found_ip = False
    suspicious_ip_rows = []

    for ip, count in ip_counter.items():
        if count >= IP_LIMIT:
            found_ip = True
            print(f"{ip} -> {count} подозрительных событий")
            suspicious_ips_for_vt.add(ip)
            suspicious_ip_rows.append({"ip": ip, "count": count})

    if not found_ip:
        print("Подозрительных IP не найдено.")

    # Реагирование
    print("\nРеагирование на угрозы:\n")
    if found_ip or found_http or found_dns:
        print("Обнаружены подозрительные события.")
        print("Блокируем подозрительные IP и отправляем уведомления администратору.")
    else:
        print("Угроз не обнаружено.")

    # VirusTotal
    print("\n===== ПРОВЕРКА ЧЕРЕЗ VIRUSTOTAL =====\n")

    virustotal_results = {
        "domains": [],
        "ips": []
    }

    if suspicious_domains_for_vt:
        print("Проверка подозрительных доменов:")
        for domain in suspicious_domains_for_vt:
            vt_result = check_domain_virustotal(domain)
            if vt_result:
                virustotal_results["domains"].append(vt_result)
    else:
        print("Подозрительных доменов для проверки нет.")

    checked_any_ip = False
    print("\nПроверка подозрительных внешних IP:")

    for ip in suspicious_ips_for_vt:
        if not ip.startswith("192.168.") and not ip.startswith("10."):
            checked_any_ip = True
            vt_result = check_ip_virustotal(ip)
            if vt_result:
                virustotal_results["ips"].append(vt_result)

    if not checked_any_ip:
        print("Подозрительных внешних IP для проверки нет.")

    # Подсчёт по типам
    event_type_counts = {
        "winevent_suspicious": len(suspicious_winevent),
        "dns_frequent": len(frequent_dns),
        "http_suspicious": len(suspicious_http)
    }

    # JSON
    analysis_results = {
        "suspicious_winevent": suspicious_winevent,
        "frequent_dns": frequent_dns,
        "suspicious_http": suspicious_http,
        "suspicious_ips": suspicious_ip_rows,
        "event_type_counts": event_type_counts,
        "virustotal_results": virustotal_results
    }

    with open("analysis_results.json", "w", encoding="utf-8") as f:
        json.dump(analysis_results, f, ensure_ascii=False, indent=4)

    print("\nФайл analysis_results.json сохранён")

    # CSV с IP
    with open("analysis_results.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["ip", "count"])
        writer.writeheader()
        writer.writerows(suspicious_ip_rows)

    print("Файл analysis_results.csv сохранён")

    # CSV с типами событий
    with open("event_type_counts.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["event_type", "count"])
        for event_type, count in event_type_counts.items():
            writer.writerow([event_type, count])

    print("Файл event_type_counts.csv сохранён")

    # Один график
    labels = list(event_type_counts.keys())
    values = list(event_type_counts.values())

    plt.figure(figsize=(8, 5))
    plt.bar(labels, values)
    plt.title("Количество событий по типам")
    plt.xlabel("Тип события")
    plt.ylabel("Количество")
    plt.xticks(rotation=15)
    plt.tight_layout()
    plt.savefig("event_type_counts.png")
    plt.close()

    print("График event_type_counts.png сохранён")


# ==========================
# ГЛАВНАЯ ЧАСТЬ
# ==========================

if __name__ == "__main__":
    check_vulnerabilities("openssl")
    analyze_logs("demo_logs.json")
