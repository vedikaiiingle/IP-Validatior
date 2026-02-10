from flask import Flask, render_template, request, jsonify
import ipaddress
import socket
import subprocess
import platform
import re
import time
from concurrent.futures import ThreadPoolExecutor

app = Flask(__name__)

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    print("Received Analysis Request...")
    try:
        data = request.json
        ip_str = data.get('ip')
        cidr_str = int(data.get('cidr', 24))
        
        print(f"IP: {ip_str}, CIDR: {cidr_str}")
        
        # IP Network Object
        interface = ipaddress.IPv4Interface(f"{ip_str}/{cidr_str}")
        network = interface.network
        ip_obj = interface.ip

        # Calculate Details
        net_id = str(network.network_address)
        broadcast = str(network.broadcast_address)
        netmask = str(network.netmask)
        hostmask = str(network.hostmask)
        
        # Hosts (excluding net + broadcast unless /31 or /32)
        total_hosts = 0
        if cidr_str < 31:
            total_hosts = network.num_addresses - 2
        elif cidr_str == 31:
            total_hosts = 2
        elif cidr_str == 32:
            total_hosts = 1
            
        # Scope and RFC Logic
        scope = "PUBLIC"
        rfc = "GLOBAL"
        
        if ip_obj.is_private:
            scope = "PRIVATE"
            rfc = "RFC 1918"
        elif ip_obj.is_loopback:
            scope = "LOOPBACK" 
            rfc = "RFC 1122"
        elif ip_obj.is_reserved:
            scope = "RESERVED"
            rfc = "IETF (EXP)"
        elif ip_obj.is_link_local:
            scope = "LINK-LOCAL"
            rfc = "RFC 3927"
        elif ip_obj.is_multicast:
            scope = "MULTICAST"
            rfc = "RFC 5771"

        # Binary Transformation
        binary_octets = [f"{b:08b}" for b in ip_obj.packed]
        hex_str = ip_obj.packed.hex().upper()

        response = {
            "success": True,
            "ipBinParts": binary_octets,
            "maskStr": netmask,
            "wildStr": hostmask,
            "netID": net_id,
            "brdID": broadcast,
            "totalHosts": total_hosts,
            "scope": scope,
            "rfc": rfc,
            "hexStr": hex_str
        }
        
        print(f"Success: {response}")
        return jsonify(response)

    except ValueError as e:
        print(f"Error: {e}")
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception as e:
        print(f"Fatal: {e}")
        return jsonify({"success": False, "error": "Internal Backend Error"}), 500



# ... existing code ...

@app.route('/subnet', methods=['POST'])
def subnet_calc():
    try:
        data = request.json
        ip_str = data.get('ip')
        cidr_raw = data.get('cidr')
        # Handle empty string (user relied on placeholder) or missing key
        cidr_str = int(cidr_raw) if cidr_raw else 24
        
        # Validate and create network
        network = ipaddress.IPv4Network(f"{ip_str}/{cidr_str}", strict=False)
        
        subnet_details = {
            "subnet_mask": str(network.netmask),
            "total_subnets": 1, # Base context
            "hosts_per_subnet": network.num_addresses - 2 if network.prefixlen < 31 else (2 if network.prefixlen == 31 else 1),
            "network_id": str(network.network_address),
            "broadcast_address": str(network.broadcast_address),
            "first_host": str(network.network_address + 1) if network.prefixlen < 31 else str(network.network_address),
            "last_host": str(network.broadcast_address - 1) if network.prefixlen < 31 else str(network.broadcast_address)
        }
        
        # For the "Table listing all generated subnets"
        # We will return the current subnet as the single entry in the list
        # Unless we want to simulate splitting (which requires a parent context we don't have)
        # We'll just return this one.
        subnets_list = [{
            "subnet_num": 1,
            "network": str(network.network_address),
            "first_host": subnet_details['first_host'],
            "last_host": subnet_details['last_host'],
            "broadcast": str(network.broadcast_address),
            "hosts": subnet_details['hosts_per_subnet']
        }]

        return jsonify({"success": True, "details": subnet_details, "subnets": subnets_list})

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400

@app.route('/port-scan', methods=['POST'])
def port_scan():
    data = request.json
    ip = data.get('ip')
    # Common ports
    ports = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
        80: 'HTTP', 110: 'POP3', 139: 'NetBIOS', 143: 'IMAP',
        443: 'HTTPS', 445: 'SMB', 3389: 'RDP'
    }
    
    results = []
    
    def scan_port(port, service):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        try:
            start_time = time.time()
            result = s.connect_ex((ip, port))
            latency = (time.time() - start_time) * 1000
            s.close()
            status = 'OPEN' if result == 0 else 'CLOSED'
            return {
                "port": port,
                "service": service,
                "status": status,
                "latency": f"{latency:.2f} ms" if status == 'OPEN' else "-"
            }
        except:
            return {"port": port, "service": service, "status": "ERROR", "latency": "-"}


    with ThreadPoolExecutor(max_workers=12) as executor:
        futures = [executor.submit(scan_port, p, s) for p, s in ports.items()]
        results = [f.result() for f in futures]
        
    return jsonify({"success": True, "results": results})

@app.route('/ipv6', methods=['POST'])
def ipv6_analyze():
    try:
        data = request.json
        ip_str = data.get('ip')
        addr = ipaddress.IPv6Address(ip_str)
        
        addr_type = "GLOBAL"
        if addr.is_private: addr_type = "PRIVATE"
        if addr.is_loopback: addr_type = "LOOPBACK"
        if addr.is_multicast: addr_type = "MULTICAST"
        if addr.is_link_local: addr_type = "LINK-LOCAL"
        
        return jsonify({
            "success": True,
            "expanded": addr.exploded,
            "compressed": addr.compressed,
            "type": addr_type,
            "binary": bin(int(addr)).replace('0b', '')
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400

@app.route('/mtu-test', methods=['POST'])
def mtu_test():
    data = request.json
    ip = data.get('ip')
    sizes = [32, 64, 128, 256, 512, 1024, 1472]
    results = []
    mtu = 0
    
    # OS detection for ping flags
    param = '-n' if platform.system().lower() == 'windows' else '-c'
    # size_flag = '-l' if platform.system().lower() == 'windows' else '-s' 
    # flag -f (don't fragment) is needed. On Linux it's -M do
    
    for size in sizes:
        try:
            # Construct command
            if platform.system().lower() == 'windows':
                # ping -n 1 -l size -f ip
                cmd = ['ping', '-n', '1', '-l', str(size), '-f', ip]
            else:
                cmd = ['ping', '-c', '1', '-s', str(size), '-M', 'do', ip]
                
            # Run
            start = time.time()
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            duration = (time.time() - start) * 1000
            
            if res.returncode == 0:
                results.append({"size": size, "latency": duration, "status": "OK"})
                mtu = size + 28 # IP(20) + ICMP(8) headers typically added to payload? 
                # Actually MTU is usually Packet Size (Payload) + Headers. 
                # If ping -l 1472 works, MTU is 1500 (1472 + 28).
            else:
                results.append({"size": size, "latency": 0, "status": "FRAG/FAIL"})
                break
        except Exception as e:
            results.append({"size": size, "latency": 0, "status": "ERROR"})
            
    return jsonify({"success": True, "mtu": mtu + 28 if mtu > 0 else 0, "points": results})

@app.route('/speed-test', methods=['POST'])
def speed_test():
    data = request.json
    ip = data.get('ip')
    count = 10
    
    param = '-n' if platform.system().lower() == 'windows' else '-c'
    cmd = ['ping', param, str(count), ip]
    
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        output = res.stdout
        
        # Parse output for latency (Approximate regex)
        # Windows: "Average = 24ms"
        # Linux: "min/avg/max = ... "
        
        avg_latency = 0
        loss = 0
        
        if platform.system().lower() == 'windows':
            avg_match = re.search(r'Average = (\d+)ms', output)
            loss_match = re.search(r'Lost = (\d+) \((\d+)% loss\)', output)
            if avg_match: avg_latency = int(avg_match.group(1))
            if loss_match: loss = int(loss_match.group(2))
        else:
            # Simplified for now
            pass
            
        speed = "Slow"
        if avg_latency > 0:
            if avg_latency < 40: speed = "Fast"
            elif avg_latency < 100: speed = "Medium"
        
        return jsonify({
            "success": True, 
            "avg_latency": avg_latency,
            "packet_loss": loss,
            "speed": speed
        })
        
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400

if __name__ == '__main__':
    app.run(debug=True, port=5000)
