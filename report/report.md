# Coursework 1: Set Exercises - PCAP Analysis

## Question set

### Part 1: Initial Infection & File Transfer

- Home IP -> `10.9.23.102`
- Suspicious stuff -> `maldivehost.net`

1. When did the initial malicious HTTP connection occur? (Provide the date and time in yyyy-mm-dd hh:mm:ss format)
    `2021-09-24 16:44:38`

2. What is the name of the compressed file that the victim downloaded?
   `documents.zip`

3. Which domain hosted the malicious compressed file?
   `attirenepal.com`

4. What is the name of the file located inside the compressed archive?
    `chart-1530076591.xls`

5. Identify the specific web server software (Server header) running on the malicious IP address that served the compressed file
    `Litespeed` 

6. What is the version number of the web server identified in the previous question
    `PHP/7.2.34`

7. Identify the three additional domains that were involved in downloaded malicious files to the victim host
    - Inspect HTTPS traffic and focus on the time window between 16:45:11 and 16:45:30
    `finejewels.com.au`, `thietbiagt.com`, `new.americold.com`

### Part 2: Command and Control (C2) Activity

8. Which Certificate Authority (CA) issed the SSL certificate for the first domain identified in question 7?
    `GoDaddy.com`
   
9.  What are the two IP addresses of the Cobalt Strike servers? (Provide them in sequential order)
    - Inspect the Conversations menu option
    `185.106.96.158`, `185.125.204.174` 
    - Initially thought the ip addr of `maldivehost.net` was the second ip cobalt strike server however it makes more sense for it to be extraction

10. What is the value of the Host header for the first Cobalt Strike IP address?
    - Apply a filter to isolate DNS queries
    `ocsp.verisign.com`

11. What is the domain name associated with the first Cobalt Strike IP address?
    - Take a closer look at HTTPS (443)
    `survmeter.live`
  
12. What is the domain name associated with the second Cobalt Strike IP address
    - Apply a filter to capture HTTP POST requests
    `securitybusinpuff.com` 
  
13. What is the domain name used for the post-infection traffic?
    `maldivehost.net`

14. What are the first eleven characters of the data the victim host sends to the malicious domain identified in the previous question?
    `zLIisQRWZI9`
    
15. What was the length of the first packet the victim sent to the C2 server?
    `281 bytes`

16. What was the Server header value for the malciious domain from question 13?
    `Apache/2.4.49 (cPanel) OpenSSL/1.1.1l mod_bwlimited/1.4`

### Part 3: Final Exfiltration/Check-in

17. What was the date and time (in yyyy-mm-dd hh:mm:ss UTC format) when the DNS query occured for the domain used by the malware to check the victims external IP address?
    `2021-09-24 17:00:04`

18. What was the domain name in the DNS query from the previous question?
    `api.ipify.org`

19. What was the first email address observed in the SMTP traffic in the pcap file?
    - The MAIL FROM address
    `farshin@mailfa.com`

20. Follow the stream from Q19. What is `ho3ein.sharifi's` password?
    `MTM2OTEzNjk=` -> need to decrypt / unhash
    `13691369`

## Report (1000 Words)
- 1000-word limit incident writeup, inclusive of evidence
- Submitted as a single pdf

### Section 1 - Introduction
- What you are covering and why, how the report is structured

- Cobalt Strike attack, credential extraction during exfiltration
- Mutli-stage attack involving the use of Cobalt Strike, credential exfiltration (base 64)
- Why
  - Gathered information via `SMTP` which contains usernames and passwords
- Report includes: 
  - Methodology -> Tools used for the intrusion analysis, how I performed intrusion analysis to detect infected systems, 
  - Results -> Presenting the results gathered from the methodology
  - Conclusion -> Prevention techniques regarding this incident, and any open issues/challenges
  - References

On the 24th September 2021 at 16:44:38, an incident occured with the 

### Section 2 - Methodology
- Provide screenshots of the analysis using appropriate tool(s), inputs, and outputs to evidence the application of knowledge
- What are the tools to be used for the intrusion analysis?
    - Wireshark
      - Kali Linux Distro 
      - Base64 decoder -> For SMTP
    - Wireshark filters
        - Initial infection `http and (!ssdp)`
        - Post infection -> `http.request.method == "POST"` 
          - 3 HTTPS connections -> `(frame.time >= "2021-09-24 16:45:11 UTC and frame.time <= "2021-09-24 "16:45:30 UTC") and tcp.port eq 443` 
        - Cobalt Stike servers -> Statistics -> Conservations -> TCP -> filter by packet
        - Recon -> `(dns) and (frame.time >= "2021-09-24 16:44:38 UTC) and (frame.contains "ip")`
        - Exfil -> SMTP
        - Custom filters
          - `basic` -> `(http.request or tls.handshake.type eq 1) and !(ssdp)`
          - `basic+` -> `(http.request or tls.handshake.type eq 1 or (tcp.flags.syn eq 1 and tcp.flags.ack eq 0)) and !(ssdp)`
          - `basic+dns` -> `(http.request or tls.handshake.type eq 1 or (tcp.flags.syn eq 1 and tcp.flags.ack eq 0) or dns) and !(ssdp)` 
        - -> why choose those columns
    - Wireshark columns
      - Standard -> No, Time, Source, Destination, Protocol, Length, Info
      - Customised -> Time, Source address, Source port, Destination address, destination port, Domain, Info, UTC

The main tools I used for diagnosing this incident was wireshark on a Kali Linux system, as well as VirusTotal for analysisng suspicious domain names and IP addresses (MAYBE). Along with using an online base64 decoder to decode some of the information located during the exfiltration phase of the attack. 

___

In addition to using Wireshark on Kali Linux, I also changed the default wireshark configuration to include some pre defined filters, and changed the values for some of the columns. For example, by adding columns like source address, source port, destination adress and destination port, this allows to quickly overview the contents of the packet without examining or exporting the packet further. For domain, seeing the domain of an IP address can be used for detecting signs of domain fronting as it shows the comparison betwen destination IP and the domain column. Also by changing the traditional time, from time since beginning of capture to UTC, to ensure consistent timings across all timezones.

___

- Explain how you perform the intrusion analysis to identify the infected system information
  - IP address, MAC address, hostname, user account name of the infected machine, indicator of the infection, how the system got infected
  - NEED TO FIND MAC ADDRESS + HOSTNAME + USER ACCOUNT NAME OF THE INFECTED MACHINE

- Topics need to include
  - Initial infection
    - Noticed infected device downloading `documents.zip` from `attirenepal.com`
  - Cobalt Strike Servers
    - `maldivehost.net` -> http traffic + random URI's + packet length (min: 265, max: 297) + time after initial download: 1 min 36s + frequent POST activity over HTTP
    - `survmeter.live` and `securitybusinpuff.com`
      - Statistics -> Conversations -> TCP -> Sort by packet number -> High number = odd?
  - Host header camo
    - data to and from `ocsp.verisign.com` is actually from `survmeter.live`
      - IP mismatch
  - Credential Exfil
    - Filtered smtp traffic
    - Encoded base64, decoded base64

To spot the initial infection, I applied my `basic` filter (`(http.request or tls.handshake.type eq 1) and !(ssdp)`) which isolates HTTP/HTTPS traffic and excludes any SSDP (Simple Service Discovery Protocol) packets from the search, as they are not relevant. 

---

From those results I looked for any GET or POST requests that are made to any websites that contain unusual domain names or even executables (.zip, .dll, .exe) that use port 80 as a means for data transfer (NOT SURE). Those packets which I deemed as unusual are then exported using wireshark's builtin 'Export Object' function, where I can analyse the content of those packets and see if there are any other files located within. (MORE WORK)

As the initial infection takes place at 16:44:38, I set a filter (`(frame.time >= "2021-09-24 16:45:11 UTC and frame.time <= "2021-09-24 "16:45:30 UTC") and tcp.port eq 443`) looking at the HTTPS traffic 1 minute after initial exposure. WHAT AM I LOOKING FOR? (MENTION THE HTTPS CONNECTIONS POSSIBLY)
  - Rapid connections with HTTPS in less than 15s
  - Cheap digital certificates

---

To identify the use of CSS (Cobalt Strike Servers), I used the Conversations menu from the Statistics tab, where I filtered all traffic under the TCP sub tab, and then sorted that tab by number of packets. As Cobalt Strike beacons frequently communicate to the attacker from the infected device through HTTP/HTTPS traffic, this can result in CSS having a much higher packet count compared to normal web browsing. To further clarify the identity of the Cobalt Strike Servers, I would also look for communications that operate on the HTTP/HTTPS ports (port 80, 8080 and 443) and then compare the IP addresses found from the two and see if any matches appear. 

___

Next, I would find the identity of the CSS by taking each of the IP addresses found in the previous point to be passed through a DNS filter, like `dns.a eq x` where `x` is the IP address. (WHY)

___

Next, I searched for any evasion techniques the CSS's might use to avoid being detected by the IDS/IPS. In particular, searching for domain fronting, where I applied a filter `ip.addr == x` (where `x` is the IP address of the CSS), where I am looking for any POST or GET requests which are associated with that CSS. For each of the packets found, I analysed the contents by following the HTTP packet focusing on the Host Field, located in the Hypertext Transfer Protocol section and the Destination Field, located in the Internet Protocol section and seeing if those two values match. If they don't match and the Host field is a legitimate service (e.g. google.com or microsoft.com) and the Destination IP is something different to the Host field, then that might be a sign of domain fronting. (NEED TO LINK TO EXFIL)

(POSSIBLY)
Additionally checking the URI of each packet could help tell if the packet is genuine or not. As if the URI is from a type of service (e.g. `ocsp`) then the URI will have a structured path with certificate serial numbers. Whereas malicious traffic will have random strings with no structure, merely using the front of service to bypass detection.

Next I looked for any signs of exfiltration, by looking at the time after the initial infection and any frame containing "ip" I applied this filter `(dns) and (frame.time >= "2021-09-24 16:44:38 UTC) and (frame.contains "ip")`. As attackers often use services like `ipify` or `whatismyip` to get the external IP address of the infected device, as well as gain some knowledge about the device's setup (e.g. Is the device using a VPN or proxy? Is the device behind a NAT or firewall?) and network infrastructure.

As the attacker was looking for way to obtain the device's external IP address then the attacker might be ready to exfiltrate through the use of emails or messages. Starting by filtering through SMTP traffic and by using the filter `smtp and (frame.contains "FROM" || frame.contains "SUBJECT")` wireshark will filter all packets containing "FROM" or "SUBJECT", as these packets could be potentially unencrypted. Most 'normal' traffic that is passed through SMTP is encrypted but when an attacker is looking to send data to themselves from the infected device, the attacker may not encrypt the message (WHY). Which means I can potentially export the packet and view the contents of what is being sent, potentially revealing what the attacker wants whether that is sensitive credentials or something worse.
  (WHY START WITH SMTP) 

### Section 3 - Results
- Present and explain the results
- **Use the answers to the quiz questions to guide your writeup**
- Please provide screenshots of the results as evidence

At `16:44:38`, `10.9.23.102` downloaded `documents.zip` from `attirenepal.com` (IP: `85.187.127.4`) over `HTTP`. Where the zip contained a `chart-1530076591.xls` file.

33 seconds later after the intial download of `documents.zip`, at `16:45:11` to `16:45:30`, `10.9.23.102` setup 3 HTTPS connections with `finejewels.com.au`, `thietbiagt.com`, `new.americold`.

Additionally at `16:46:16` to `16:56:44`, a series of repeated POST requests were made to `maldivehost.net` (IP: `208.91.128.6`) which all contained random URIs, as well as (SOMETHING ABOUT PAYLOADS + CONSISTENT LENGTH SIZE)
  - Min packet length -> 265 bytes
  - Max packet length -> 297 bytes
  - Could be posting information about the system or the device OR telling the attacker that the device has been infected

At `16:53:28`, `10.9.23.5` resolved a DNS query by `10.9.23.102` for `securitybusinpuff.com` (IP: `185.125.204.174`) and at `16:55:10`, `10.9.23.102` did another DNS query but for `survmeter.live` (IP: `185.106.96.158`). These IP's match up with the details found for the Cobalt Strike Servers mentioned in the methodology section.

Between `16:55:08` and `17:02:22`, A number of GET and POST requests were made to `ocsp.verisign.com`, however those POST requests were not going to `ocsp.verisign.com` but to `survmeter.live` instead. 
  - Host/IP mismatch, random URI -> Cobalt strike using mimicking OCSP traffic to evade IDS/IPS detection
  - GET requests -> pull in tasks
  - POST requests -> tells the attacker the status of those tasks 

At `17:00:04`, a DNS query for `api.ipify.org` was made, suggesting that the attacker made this DNS query to get the infected device's external IP address, as well as extra information regarding if the device is using a VPN or proxy.

Finally, by analysing SMTP traffic, some of the traffic carried base64 encoded credentials. For example, at `17:02:49` a `MAIL FROM ho3ein.sharifi@mailfa.com` contained a encoded username and password using Base64. 
- `aG8zZWluLnNoYXJpZmlAbWFpbGZhLmNvbQ==` -> `ho3ein.sharifi@mailfa.com` - username
- `MTM2OTEzNjk=` -> `13691369` - password


### Section 4 - Conclusion and References
- Conclude with prevention techniques on how you can prevent such future incidents
- Discuss any relevant open issues/challenges

- Issues / challenges
  - Data leakage -> GDPR 
  - Business implications
  - Could still be located in the system
  - As the attacker exfiltrated we still don’t know if the beacons have completely left the system
  - The exposed sensitive credentials could mean for account takeover, where the attackers can access even more sensitive data
  - Breach of GDPR as well -> fines to company as data is not properly secured


- Preventation techniques
  - IDS/IPS rules -> include rules for GET and POST requests that if random URI's are detected then they need to be flagged 

```
alert tcp $HOME_NET any -> $EXTERNAL_NET
```

#### References

- https://unit42.paloaltonetworks.com/unit42-customizing-wireshark-changing-column-display/
- https://www.imperva.com/learn/application-security/cobalt-strike/ POSSIBLY
- https://www.resolver.com/blog/write-effective-security-incident-report/
- https://cloud.google.com/blog/topics/threat-intelligence/defining-cobalt-strike-components
- Labs session 3 -> Using Wireshark – Display Filter Expressions
- Lecture 5 -> Intrusion analysis-Wireshark
- https://www.threatdown.com/blog/explained-domain-fronting/
- https://docs.snort.org/rules/
- https://snort.org/rule_docs/1-16900

## Notes

- Timeline

| Time | Event |
| ---- | ----- |
| 16:44:38 | GET `documents.zip` |
| 16:45:11-25 | HTTPS connections |
| 16:46:16 | POST to `maldivehost.net` |
| 16:53:28 | DNS query for `securitybusinpuff.com` |
| 16:55:08 | GET requests to `ocsp.verisign.com` / `survmeter.live` |
| 16:55:10 | DNS query for `survmeter.live` |
| 17:00:04 | DNS query for `api.ipify.org |
| 17:02:46 | SMTP exfiltration |  

- Initial infection: `2021-09-24 16:44:38` `documents.zip` was downloaded to `10.9.23.102` from `attirenepal.com` containing a `chart-1530076591.xls` file
- HTTPS connections to `finejewels.com.au`, `thietbiagt.com`, `new.americold.com` (GoDaddy CA)
- C2 activity
  - POST to `maldivehost.net`
  - DNS for `securitybusinpuff.com` (`185.125.204.174`) and `survmeter.live` (`185.106.96.158`)
  - GET/POST to `ocsp.verisign.com`, IP routes to `survmeter.live`
- Recon
  - DNS query to `api.ipify.org` to check external IP address of infected device
- Exfil
  - SMTP traffic with Base64-encoded credentials (`farshin@mailfa.com`, `ho3ein.sharifi@mailfa.com`) 

  - Initial infection
    - `2021-09-24 16:44:38` `documents.zip` downloaded to `10.9.23.102`
    - 3 Additional domains that helped in the download of the malicious file
      - `16:45:11` -> `finejewels.com.au`
      - `16:45:21` -> `thietbiagt.com`
      - `16:45:25` -> `new.americold.com` 

  - Command and Control
    - IP Addresses of Cobalt Strike Servers (`185.106.96.158`, `185.125.204.174`)
    - `16:46:16` -> `HTTP POST` to `maldivehost.net`
      - `16:53:23` -> `HTTP POST` with `maldivehost.net` ends
      - `16:53:24` -> `HTTP GET` to `r3.i.lencr.org` -> `Internet Research Group`
      - `16:53:26` -> `HTTP GET` to `x1.i.lencr.org`

    - `16:53:28` -> query response to `securitybusinpuff.com` at `185.125.204.174` 
    - `16:55:10` -> query response from `survmeter.live` at `185.106.96.158` 

    - `16:57:10` -> `HTTP POST` to `ocsp.verisign.com`
    - `16:57:15` -> `HTTP POST` to `ocsp.verisign.com`

  - Exfiltration
    - `17:00:04` DNS query of `api.ipfy.org` to get users external IP address
    - First email observed in smtp -> `farshin@mailfa.com` at `17:02:46`
    - Second email observed in smtp -> `ho3ein.sharifi's` at `17:02:49`

  - Post infection traffic
    - A lot of `HTTP POST` requests to `maldivehost.net` -> DETAIL ABOUT PACKETS WERE SENT (e.g. time frame, length, content? -> SMTP possibly)
    - DNS query of `api.ipfy.org` to get users external IP address at `2021-09-24 17:00:04` 

  - Times of POST requests to `maldivehost.net`
    - 1st -> `16:46:16`
    - 2nd -> `16:46:41`
    - 3rd -> `16:47:06`
    - 4th -> `16:47:31`
    - 5th -> `
        
- Questions
    - !!HOW DID THEY DOWNLOAD THE FILE IN THE FIRST PLACE?!!
      - User accessed `attirenepal.com` via HTTP

     - WHY WAS THE `documents.zip` marked as infectious
      - After a download of a file a series of suspicious `POST's` are made to a dns over `HTTP`. Plus the file was downloaded over port 80

    - What is the significance of `10.9.23.5` and DNS
      - Router Gateway possibly for DNS 

    - Why are the 3 additional domains that were used to aid the download of `documents.zip` flagged as suspicious?
      - Use `VirusTotal` and they are flagged as suspicious
      - Within a short time frame

    - What is the significance of `10.9.23.102` sending lots of `POST` requests to `maldivehost.net` at `16:46:16`
      - Over `HTTP`
      - `maldivehost.net` is the post infection traffic, could be sending messages telling the attacker "The user has downloaded the infectious file" or something

    - What is the significance of `maldivehost.net`, `ocsp.verisign.com`/`survmeter.live` and `securitybusinpuff.com`
        - `maldivehost.net` -> First phase of C2, possibly fetching information about the machine and performing `POST` requests to attackers
        - `ocsp.verisign.com` -> Attackers set the HTTP Host to a legitimate service so that the traffic going to that domain is not flagged as suspicious by the IDS/IPS. But in fact the data going to `oscp.verisign.com` is being routed to `survmeter.live` which is one of the attacker controlled IP addresses.
          - Matches with the `GET` and `POST` requests
          - `GET` requests -> receving tasks from attackers to perform
          - `POST` requests -> sending information about device, network, user and the status of those tasks
          - Evidence: Host header vs destination iP dont match, random looking URI tokens
        - `securitybusinpuff.com` acts as the backup, incase `survmeter.live` gets shutdown or discovered, attackers can switch to the backup to keep up operations

    - Why is the infected device making GET and POST requests to `ocsp.verisign.com`?
      - The attackers use `ocsp.verisign.com` as a front to classify data coming in and out of this address as legitimate, but in fact it routes data to an attacker controlled IP address `survmeter.live`

    - Explain `r3.i.lencr.org` and `x1.i.lencr.org` and their impact on everything
      - e.g. Role in the cobalt strike servers
      - `lencr.org` is a domain owned by `Lets Encrypt` which hosts data that is referenced inside the certificates they issue
      - Possibly triggered from previous HTTPS connections as contain the names of 
      - NOT SURE
- Notes
  (NORMAL - POSSIBLY IGNORE)
  - At `16:53:24` and `16:53:26` a series of `GET` requests are made to `r3.i.lencr.org` and `x1.i.lencr.org` over `HTTP` traffic
      - `Let's Encrypt OCSP` -> CA
      - Possibly normal traffic 
      - Possibly flagged from previous HTTPS connections to check the certificates
      - WHY 5 MINUTES AFTER ESTABLISHING CONNECTION?
- `17:02:22` `HTTP GET` ends with `ocsp.verisign.com`
- MAYBE MENTION TCP/IP LAYER

## Draft 1 

### Methodology 

•	What are the tools to be used for the intrusion analysis
•	Explain how you perform the intrusion analysis to identify the infected system information (IP address, MAC address, hostname, user account name of the infected machine)
•	Include an indicator of the infection, and how the system got infected
•	Provide screenshots of the analysis using appropriate tool(s), inputs and outputs to evidence the application of knowledge


- Next, I searched for any evasion techniques that the CSS’s might use to avoid being detected by the IDS/IPS, such as domain fronting. By using the IP addresses found from the conversation’s menu parsing them through an IP address filter, I can see all the traffic that is linked with each Cobalt Strike Server. From there, I am looking for any POST or GET requests that are made from these addresses, paying attention to the value in the Host field, MAYBE SOME ABOUT HTTP/PORT 80 and by comparing the Host Field and the Destination IP, I can see if the attacker is performing evasion techniques AND BY LOOKING AT THE URI
- If CSS was used then Cobalt Strike beacons often communicate to the attacker from the infected device through HTTP/HTTPS traffic (port 80, 8080 and 443). Which can result in CSS having a much higher packet count compared to normal web browsing and being able to be spotted from the conversations menu.
- As the attacker is looking for ways to obtain the devices external IP, the next step is to check if the attacker is attempting to use emails or messages as a means of escaping with the data. By using this filter, it filters through all packets using the SMTP protocol and if they contain any words like “From:” or “Subject:”. As this filter basically looks for unencrypted data that is being passed through SMTP, as an attacker may not bother to encrypt data that is being sent to themselves from the infected device. If that is the case, I can then export the packet using the Wireshark feature from earlier and analyse the contents of the packet. Potentially revealing what the attacker is after whether that is credentials or something more sensitive.

### Results

•	Present and explain the results
•	Use the answers to the quiz questions to guide your writeup
•	Provide screenshots of the results as evidence


- As a result, by looking at `HTTP` traffic the device with IP address of `10.9.23.102` performed a `GET` request to `attirenepal.com` (IP: `85.187.128.24`), where the infected device received a `200 OK` from `85.187.128.24` zip file called `documents.zip` of length `580 bytes`, where inside contained a file named `chart-1530076591.xls`. 

- At `16:45:11`, 33s after the initial download of `documents.zip`, 3 `HTTPS` connections were established within a 15s timeframe: `finejewels.com.au` at `16:45:11`, `thietbiagt.com` at `16:45:21` and `new.americold.com` at `16:45:25`. Each of these domains were issued a digital certificate by GoDaddy
  - Deploying cobalt strike beacon components
  - All issued by GoDaddy CA

- At `16:46:16`, 1 minute 38s after initial exposure, a series of `POST` requests were made to a domain by the name of `maldivehost.net` over `HTTP` traffic. These `POST` requests contained random URI paths as well as random inside content indicating that `maldivehost.net` may be suspicious or involved in the attack.
- Intermittent `POST` requests from `16:46:16` - `16:46:44`
- Could use virustotal to back up
  
- MAYBE MENTION COBALT STRIKE SERVERS HERE
  - Statistics -> Conservations -> TCP -> Packet number
  - Mention why `185.125.204.174` and `185.106.96.158`, why not the other ones on port 443 and 65400
    - Aligns with cobalt strike attacks operating on HTTP ports
    - Mention how it links with `ocsp.verisign.com`
By looking at the conservations menu in the wireshark statistics menu, and then filtering by TCP and then sorting via packet number. There was an alarmingly high number of packets being sent to IP address `185.125.204.174:8080` and `185.106.96.158:80`
  
- At approximately `16:53:28` and at `16:55:10`, the infected device `10.9.23.102` sends DNS queries to `10.9.23.5` to resolve some IP addresses `185.125.204.174` and `185.106.96.158`. Which mentioned earlier point to the primary and secondary cobalt strike servers `securitybusinpuff.com` and `survmeter.live` -> USED FOR LATER
  - Establish connection with cobalt strike servers

- At `16:55:08` the infected device starts making `GET` requests to `ocsp.versign.com` which is one of the cobalt strike servers. By using the IP address for `ocsp.verisign.com` as a filter for DNS, we find out that `ocsp.verisign.com` is routing traffic to `survmeter.live`
  - Assume fetching tasks from attacker (e.g. )

- `16:56:44` - Last POST to `maldivehost.net` -> All traffic to `ocsp.verisign.com` -> SIGNIFICANCE
  - Shifting C2 SERVERS MAYBE?
  
- At `16:57:10` a `POST` request was made to `ocsp.verisign.com` over `HTTP` traffic. This `POST` was rerouted to `survmeter.live` as the IP address used for `oscp.verisign.com` can be used to apply as a DNS filter 
  - Mimic OCSP traffic so its not flagged by IDS/IPS
  - Repeated again at `16:57:15`

- At `17:00:04` the infected device sent a DNS query to `10.9.23.5` to resolve `api.ipify.org` which returns the infected device's external IP address
  - The attacker did this to find out if the device is behind a VPN or a proxy

- At `17:02:46` the first email was found in `SMTP` containing usernames and passwords from `farshin@mailfa.com` and `ho3ein.sharifi@mailfa.com` at `17:02:49`
    - Credential exfiltration via email
    - Where the `STMP` from `ho3ein.sharifi@mailfa.com` contained 
      - `aG8zZWluLnNoYXJpZmlAbWFpbGZhLmNvbQ==` -> `ho3ein.sharifi@mailfa.com`
      - `MTM2OTEzNjk=` -> `13691369` -> Assuming password
      - Both Base64
      - `17:02:46` `farshin@malifa.com` + `17:02:49` `ho3ein.sharifi@mailfa.com` -> Failed
      - `17:03:30` `cristianodummer@cultura.com.br` -> Success

- Then at `17:02:46`, by analysing `SMTP` traffic an email from `farshin@mailfa.com` was detected, which contained usernames and passwords both encoded by base64. This is a sign of credential exfiltration via email.
  - Mention the 3 successful/unsuccessful attacks

- Between 16:55:08 and 17:02:22, several GET and POST requests were made to ‘ocsp.verisign.com’ (IP: 185.106.96.158) over HTTP. As mentioned previously, the IP address for ‘survmeter.live’ (one of the Cobalt Strike Servers) matches with the IP address of ‘ocsp.verisign.com. So, the data being sent and received from ‘ocsp.verisign.com’ is coming from the attacker-controlled domain ‘survmeter.live’. 

### Conclusion 

- •	Implementing rules on the IDP/IPS to flag HTTP POST requests
- Alert to Host/IP mismatches
•	Block connections with known Cobalt Strike servers
o	Maybe using updated Snort list
•	Flagging ‘whatismyip’ or similar DNS queries 
•	Education regarding phishing 

- Finally, at 17:02:49, a SMTP packet contained a base64 encoded username and password from ‘ho3ein.sharifi@mailfa.com’. When decoded translates from ‘G8zZWluLnNoYXJpZmlAbWFpbGZhLmNvbQ==’ to ‘hoe3ein.sharifi@mailfa.com’ (username) and ‘MTM2OTEzNjk=’ to ‘13691369’ (password). MORE WORK POSSIBLY (SENT WHERE???)

- MAC ADDRESS 00:08:02:1C:47:ae
- Hostname? DESKTOP-IOJC6RBQ
- Snort rule


alert tcp any any -> any 80 (
  msg: "Cobalt Strike Domain Fronting",
  
)