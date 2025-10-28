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

- Today I am covering a Cobalt strike attack
- Report includes a methodology going over the setup of my wireshark configuration and how i used wireshark to spot suspicious stuff? Report also includes a results section detailing what happened as well as a Conclusion at the end detailing open issues and challenges that can happen from this type of attack as well as techniques to prevent this attack from happening again.

### Section 2 - Methodology
- What are the tools to be used for the intrusion analysis?
    - Wireshark
    - Wireshark Filters -> `basic`, `basic+` and `basic+dns`, columns (e.g. ) -> why choose those columns
  
- Explain how you perform the intrusion analysis to identify the infected system information
  - IP address, MAC address, hostname, user account name of the infected machine, indicator of the infection, how the system got infected

- By looking at the `HTTP` traffic i noticed the home device `10.9.23.102` performing a GET request over HTTP/port 80
  - WHY LOOK AT HTTP TRAFFIC?
  
- Provide screenshots of the analysis using appropriate tool(s), inputs, and outputs to evidence the application of knowledge

### Section 3 - Results
- Present and explain the results
- **Use the answers to the quiz questions to guide your writeup**
- Please provide screenshots of the results as evidence

- At `2021-09-24 16:44:38`, device with IP address `10.9.23.102` performed a `HTTP GET` request over Port 80 to IP: `85.187.128.24` with domain name of `attirenepal.com` sent the user of the device a zip file using the `Litespeed` server by the name of `documents.zip` of length `580 bytes`. Which inside contained a file named `chart-1530076591.xls`. -> WHY WAS THIS MARKED AS INFECTIOUS -> after a download of a file a series of suspicious `POST's`are made to a dns over `HTTP Port 80`.
  
- During the download of the malicious file, 3 other domains were used to to download the suspicious `documents.zip`: `finejewels.com.au`, `thietbiagt.com` and `new.americold.com` between the times of `16:45:11` and `16:45:25`
  - Deploying cobalt strike beacon components
  - All issued by GoDaddy CA
  - Over `HTTPS`
  
- After initial download, a series of `HTTP POST` requests are made to `maldivehost.net` from the infected device, which I assume are messages to the post infection traffic telling the user has downloaded the infected file.
  - Over `HTTP`
  
- At `16:53:28`,`10.9.23.102` queries a DNS for `securitybusinpuff.com` where it returns `185.125.204.174`.
- Similarly, `10.9.23.102` also queries a DNS for `survmeter.live` where it returns `185.106.96.158`
  
- Following on from the DNS queries, at `16:57:10` a `HTTP POST` requests are made to `ocsp.verisign.com` where they are then routed to `185.106.96.158` aka `survmeter.live` (Primary Cobalt strike server), and also at `16:57:15` to the same address
  - To disguise as normal traffic

- At `17:00:04` the infected device `10.9.23.102` does a DNS query of `api.ipfy.org` to get the users external IP address
  - Attacker can get information of the setup of the network -> reconnaissance

- At `17:02:46` the first email was found in `SMTP` containing usernames and passwords from `farshin@mailfa.com` and `ho3ein.sharifi@mailfa.com` at `17:02:49`
    - Beacon attempts at extracting information

### Section 4 - Conclusion and References
- Conclude with prevention techniques on how you can prevent such future incidents
- Discuss any relevant open issues/challenges

- Issues / challenges
  - Data leakage -> GDPR 
  - Business implications

- Preventation techniques
  - 

## Notes

| Time | Event | Source | Destination | Why |
| ---- | ----- | ------ | ----------- | --- |
| 16:44: 38 | 

- Timeline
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
        
- Questions
    - !!HOW DID THEY DOWNLOAD THE FILE IN THE FIRST PLACE?!!
      - User accessed `attirenepal.com` via HTTP
    - What is the significance of `10.9.23.5` and DNS
      - Gateway possibly
    - What is the significance of `10.9.23.102` sending lots of `POST` requests to `maldivehost.net` at `16:46:16`
      - Over `HTTP`
    - Explain `r3.i.lencr.org` and `x1.i.lencr.org` and their impact on everything
      - e.g. Role in the cobalt strike servers
      - Over `HTTP`
    - Why are the 3 additional domains that were used to aid the download of `documents.zip` flagged as suspicious?
      - Over `HTTPS`
    - Why is `ocsp.verisign.com` suspicious
      - Over `HTTP`
