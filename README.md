# Network Sniffer SOC Edition 
**Ferramenta avançada de monitoramento, análise forense e detecção de protocolos inseguros desenvolvida em Python.**

O **Network Sniffer SOC Edition** é uma evolução do toolkit, focado em visibilidade profunda (DPI) e segurança ativa. Além de capturar tráfego, esta versão atua como um sensor de rede, identificando transmissões de dados vulneráveis e preparando arquivos para análise forense digital.

---

##  Funcionalidades 

- **Detecção de Protocolos Inseguros:** Alertas visuais automáticos ao detectar tráfego em texto claro (HTTP, FTP, Telnet, POP3, IMAP).
- **Resolução de DNS Reverso:** Tradução dinâmica de endereços IP para nomes de domínio, facilitando a identificação de ativos externos.
- **Persistência Forense (.pcap):** Exportação automática de toda a sessão de captura para arquivos compatíveis com Wireshark.
- **Análise Multicamadas:** Inspeção detalhada de cabeçalhos das camadas de Rede (IP) e Transporte (TCP/UDP/ICMP).
- **Interface Otimizada:** Logs estruturados com timestamp e contador de pacotes para auditoria.

---

##  Tecnologias Utilizadas

- **Python 3.x**
- **Scapy:** Biblioteca principal para manipulação e dissecação de pacotes.
- **Socket:** Para integração com serviços de resolução de nomes de rede.

---

Análise de Segurança (Aviso Legal)
Este roteiro foi desenvolvido exclusivamente para fins educacionais e auditorias de segurança autorizadas.

Ética: O uso desta ferramenta contra alvos sem permissão prévia é ilegal.

Responsabilidade: O autor não se responsabiliza por qualquer uso indevido ou danos causados a terceiros.
