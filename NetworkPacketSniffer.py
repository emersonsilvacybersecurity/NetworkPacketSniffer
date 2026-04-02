from scapy.all import sniff, IP, TCP, UDP, ICMP, wrpcap
import socket
import sys
from datetime import datetime

class SOCSniffer:
    def __init__(self):
        self.packet_count = 0
        self.captured_packets = []
        # Mapa de protocolos inseguros (Texto claro)
        self.insecure_ports = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP"}

    def get_hostname(self, ip):
        """Tenta resolver o IP para um nome de domínio (DNS Reverso)."""
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return ip

    def alertar_inseguro(self, port, proto_name):
        """Exibe um alerta visual para tráfego sem criptografia."""
        msg = f" [!] ALERTA DE SEGURANÇA: Tráfego em texto claro detectado ({proto_name}) "
        print(f"\033[91m{'!'*len(msg)}\033[0m")
        print(f"\033[91m{msg}\033[0m")
        print(f"\033[91m{'!'*len(msg)}\033[0m")

    def processar_pacote(self, pkt):
        if pkt.haslayer(IP):
            self.packet_count += 1
            self.captured_packets.append(pkt) # Guarda para o arquivo .pcap
            
            src_ip = pkt[IP].src
            dst_ip = self.get_hostname(pkt[IP].dst) # Resolução de Nome
            
            proto_info = "Outro"
            details = ""

            if pkt.haslayer(TCP):
                proto_info = "TCP"
                sport = pkt[TCP].sport
                dport = pkt[TCP].dport
                details = f"Porta: {sport} -> {dport}"
                
                # Checagem de Protocolos Inseguros
                if dport in self.insecure_ports:
                    self.alertar_inseguro(dport, self.insecure_ports[dport])

            elif pkt.haslayer(UDP):
                proto_info = "UDP"
                details = f"Porta: {pkt[UDP].sport} -> {pkt[UDP].dport}"
            
            elif pkt.haslayer(ICMP):
                proto_info = "ICMP"
                details = f"Tipo: {pkt[ICMP].type}"

            timestamp = datetime.now().strftime("%H:%M:%S")
            print(f"[{timestamp}] [#{self.packet_count}] {src_ip} -> {dst_ip} | {proto_info} | {details}")

def menu_soc():
    sniffer = SOCSniffer()
    
    print("="*60)
    print("  NETWORK SNIFFER  - SOC & BLUE TEAM EDITION")
    print("Monitorando: Protocolos Inseguros, DNS Reverso e Forense")
    print("="*60)

    try:
        # Captura pacotes e processa em tempo real
        sniff(filter="ip", prn=sniffer.processar_pacote, store=0)
    except PermissionError:
        print("\n[!] ERRO: Execute como ADMINISTRADOR (Sudo/Admin).")
    except KeyboardInterrupt:
        print(f"\n[!] Finalizando captura...")
        if sniffer.captured_packets:
            nome_arquivo = f"captura_soc_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
            print(f"[*] Salvando {len(sniffer.captured_packets)} pacotes para análise forense em: {nome_arquivo}")
            wrpcap(nome_arquivo, sniffer.captured_packets)
        sys.exit()

if __name__ == "__main__":
    menu_soc()
