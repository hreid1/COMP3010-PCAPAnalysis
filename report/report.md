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


## Report
- 1000-word limit incident writeup, inclusive of evidence
- Submitted as a single pdf

### Section 1 - Introduction
- What you are covering and why, how the report is structured

### Section 2 - Methodology
- What are the tools to be used for the intrusion analysis?
- Explain how you perform the intrusion analysis to identify the infected system information
  - IP address, MAC address, hostname, user account name of the infected machine, indicator of the infection, how the system got infected
- Provide screenshots of the analysis using appropriate tool(s), inputs, and outputs to evidence the application of knowledge

### Section 3 - Results
- Present and explain the results
- **Use the answers to the quiz questions to guide your writeup**
- Please provide screenshots of the results as evidence

### Section 4 - Conclusion and References
- Conclude with prevention techniques on how you can prevent such future incidents
- Discuss any relevant open issues/challenges
