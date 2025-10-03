from dnslib import DNSRecord, DNSHeader, DNSBuffer, DNSQuestion, RR, QTYPE, RCODE
from socket import socket, SOCK_DGRAM, AF_INET
"""
There are 13 root servers defined at https://www.iana.org/domains/root/servers
"""

root_servers = ["199.7.83.42", "202.12.27.33", "193.0.14.129", "192.58.128.30", "192.36.148.17", "198.97.190.53",
        "192.112.36.4", "192.5.5.241", "192.203.230.10", "199.7.91.13", "192.33.4.12", "170.247.170.2", "198.41.0.4"]

ROOT_SERVER = "199.7.83.42"    # ICANN Root Server
DNS_PORT = 53

dns_cache = {"A" : "B"}

def view_cache():
  try:
    cache_list = []
    for domain, ip_address in dns_cache.items():
      cache_list.append((domain, ip_address))
    return cache_list
  
  except Exception as e:
    print(f"Error viewing cache: {e}")
    return []

def clear_cache():

  try:
    dns_cache.clear()
    print("Cache has been cleared successfully.")
    return True
  
  except Exception as e:
    print(f"Error clearing cache: {e}")
    return False

def get_dns_record_with_servers(socket, domain, server_list, record_type):

  for i, server in server_list:
    try:
      print(f"Trying server {i}:{server}")
      answers, authority, additional = get_dns_record(socket, domain, server, record_type)

      if answers is not None or authority is not None or additional is not None:
        print(f"Sucess with server: {server}")
        return answers, authority, additional
      else:
        print(f"No response from server: {server}")

    except Exception as e:
      print(f"Error with server {server}: {e}")
      if i < len(server_list) - 1:
        print(f"Trying next server...")
      continue

  print(f" All {len(server_list)} servers failed for {domain}")
  return None, None, None

def get_dns_record(udp_socket, domain:str, parent_server: str, record_type):
  
  print(f"Querying {parent_server} for {record_type} of {domain}")
  
  try:
    q = DNSRecord.question(domain, qtype = record_type)
    q.header.rd = 0   # Recursion Desired?  NO

    udp_socket.settimeout(3)
    print("DNS query", repr(q))
    udp_socket.sendto(q.pack(), (parent_server, DNS_PORT))
    pkt, _ = udp_socket.recvfrom(8192)
    buff = DNSBuffer(pkt)
    
    """
    RFC1035 Section 4.1 Format
    
    The top level format of DNS message is divided into five sections:
    1. Header
    2. Question
    3. Answer
    4. Authority
    5. Additional
    """
    
    header = DNSHeader.parse(buff)

    # print("DNS header", repr(header))

    print("Response Successful")
    print(f"Response: {header.a} answers,  {header.auth} authority, {header.ar}, additional records")
    
    if q.header.id != header.id:
      print("Unmatched transaction")
      return None, None, None
    if header.rcode != RCODE.NOERROR:
      print("Query failed")
      return None, None, None

    # Parse the question section #2
    for k in range(header.q):
      q = DNSQuestion.parse(buff)
      
    # Parse the answer section #3
    answers = []  
    for k in range(header.a):
      a = RR.parse(buff)
      if a.rtype == QTYPE.A:
        ip_address = str(a.rdata)
        answers.append(ip_address)
      elif a.rtype == QTYPE.CNAME:
        cname_target = str(a.rdata).rstrip('.')
        print("You hit an alias")
        print(f"CNAME found: {domain} -> {cname_target}")
        cname_ip = resolve_domain(cname_target)
        if cname_ip:
          answers.append(cname_ip)
        return answers, None, None
        
    # Parse the authority section #4
    authority_records = []
    for k in range(header.auth):
        auth = RR.parse(buff)
        if auth.rtype == QTYPE.NS:
            ns_name = str(auth.rdata)
            authority_records.append(ns_name)
        
  # Parse the additional section #5
    additional_records = []
    for k in range(header.ar):
        adr = RR.parse(buff)
        if adr.rtype == QTYPE.A:
            ip = str(adr.rdata)[:-1]
            additional_records.append(ip)

    return answers, authority_records, additional_records
  
  except Exception as e:
    print(f"GET DNS Error resolving: {e}")
    return None, None, None    

def resolve_domain(domain_name):
  try:
    tld = domain_name.split(".")[-1]
    print(f"Resolving {domain_name}")
    print("-" * 40)

    # Step 1: Query for the root server

    print("Querying at the root server")
    print("-" * 40)
    answers, tld_server, tld_ns_ips = get_dns_record(sock, tld, ROOT_SERVER, "NS")
    print("-" * 40)

    if not tld_server:
      print("Failed to get TLD servers")
      return None
    
    print(f"Got {len(tld_server)} TLD nameservers for '{domain_name}")
    print(f"Using: {tld_server[0]}")

    if tld_ns_ips:
      tld_server_ip = tld_server[0]
      print(f"IP from Additional section: {tld_server_ip}")
    else:
      print(f"No IP in Additional section, need to resolve {tld_server[0]}")
      return None
    
    # Step 2: Query for the TLD server
    print(f"Querying at TLD server: {tld_server_ip}")
    print("-" * 40)
    answers, auth_ns_names, auth_ns_ips = get_dns_record(sock, domain_name, tld_server_ip, "NS")
     
    if not auth_ns_names:
      print("Failed to get Auth names")
      return None
    
    print(f"Got {len(auth_ns_names)} TLD nameservers for '{domain_name}")
    print(f"Using: {auth_ns_names[0]}")

    if auth_ns_ips or auth_ns_names:
      auth_server_ip = auth_ns_names[0]
      print(f"IP from Additional section: {auth_server_ip}")
    
    else:
      print(f"No IP in Additional section, need to resolve {auth_ns_names[0]}")
      return None

    # Step 3: Query for the IP address
    print("Querying TLD server for authoritative name server")
    print("-" * 40)
    answers, authority, additional = get_dns_record(sock, domain_name, auth_server_ip, "A")

    if not answers:
      print("RESOLVE DOMAIN: Failed to get authoritatve servers")
      return None
    
    ip_address = answers[0]
    print("Success!")
    print(f"Resolution path:")
    print(f"  Root server: {ROOT_SERVER}")
    print(f"    TLD server: {tld_server[0]} ({tld_server_ip})")
    print(f"      Authoritative server: {auth_ns_names[0]} ({auth_server_ip})")
    print(f"        Final IP: {domain_name} -> {ip_address}")

    return ip_address
  
  except Exception as e:
    print(f"A: Error during resolution {e}")
    return None
   
if __name__ == '__main__':
  sock = socket(AF_INET, SOCK_DGRAM)
  sock.settimeout(10)

  while True:
    print("Iterative Domain Resolver")
    print("-" * 40)
    print("Commands\n .list\n .exit\n .clear\n remove N\n")
    domain_name = input("Enter a domain name or any command > ")
    if domain_name == '.exit':
      break  
    elif domain_name == '.list':
      view_cache()
    elif domain_name == '.clear':
      clear_cache()
    elif domain_name.startswith('.remove '):
      try:
        index_str = domain_name.split(' ', 1)[1]
        index = int(index_str)

        cache_list = view_cache()
        if not cache_list:
          print("cache is empty")
        elif index < 0 or index >= len(cache_list):
          print(f"Index out of range")
        else:
          domain_to_remove = cache_list[index][0]
          dns_cache.pop(domain_to_remove)
          print(f"Removed entry at index {index}: {domain_to_remove}")
      except KeyError as e:
          print(f"Error: Domain not found in cache: {e}")
  
      except Exception as e:
        print(f"Error removing cache entry: {e}")

    elif domain_name == '':
      continue

    else:
      ip_address = resolve_domain(domain_name)

      if ip_address:
        print(f"Result: {domain_name} -> IP Address: {ip_address}")
      
      else:
        print(f"Failed to resolve {domain_name}")
      

  sock.close()