# SIEM Detection Engineering and Threat Hunting Case Study For Sangoma Switchvox Softphone VoIP

In a telemedicine clinic,  **VoIP (voice over IP)** communication is widely used. **Sangoma Softphone** is a popular VoIP platform. Using Splunk and Sysmon, I conducted proactive threat hunting and baselining in a real time production environment across endpoint computers. Rather than relying on simulated traffic inside a virtual environment, this analysis was performed directly on live workstations operating in a clinical environment. The intent was to ensure that the endpoints aren't compromised, leveraged for eavesdropping, or spoofed by malicious binaries. **Kindly note that, because of NDA policies, I made certain information obscured.**

Using **Sysmon telemetry (EventCode 1 for Process Creation and EventCode 3 for Network Connections)** alongside the **MITRE ATTandCK framework**, my goal was to map out exactly who and what Sangoma communicates with, verify binary integrity, identify software version drift, and construct automated SIEM detection rules.

[**Click Here read the official documentation for Sysmon EventCodes**](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)

My sysmon log telemetry is received into an index named sysmon, because i needed to know what communication is being carried out in the network, i drilled down on Event Code 3.

**index=sysmon EventCode=3**

![S1.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S1.png)

If you look at the field section to the left of the screen, you will see a field named app. In this field I looked for Sangoma listed amongst other software captured in the log. 

![S2.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S2.png)

Narrowing down on Sangoma alone, i used the splunk query you see in the image.
**index=sysmon EventCode=3 app=*sangoma***

![S3.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S3.png)

Now I begin looking for destination IPs that Sangoma communicated with. You will find a local IP address and the rest external IP addresses. Also noticed the resolved hostnames these IPs were resolved to, categorized as **DestinationHostname.**

`8.8.8.8` / `8.8.4.4` (`dns.google`) 

`52.4.138.215` (`ec2-52-4-138-215.compute-1.amazonaws.com`) Google Public DNS

`142.250.73.78` / `192.178.155.x` (`*.1e100.net`) Google LLC Infrastructure

`185.199.111.133` (`cdn-185-199-111-133.github.com`)

If you perform a nslookup on the IPs you’ll get to realize that these IPs are very safe.

![S4.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S4.png)

![S7.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S7.png)

This is was the nslookup scan I did for the IP `52.4.138.215, which pointed to Amazon Technologies.`

![S8.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S8.png)

I also observed some Sangoma communicated via Ports DNS 53, https 443, 6443, 5353, and then random ports within the range of 10000 - 20000.

![S5.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S5.png)

Because the Sangoma is hosted by live computers, you can see local IPs listed in the source IP field. The communications were outbound, originating from the PCs to the external world.

![S6.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S6.png)

Taking things further, I had to inspect Ports 6443 and 5353, since there aren’t standard known ports.

**index=sysmon EventCode=3 app=*sangoma* dest_port=6443**

![S9.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S9.png)

![S10.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S10.png)

![S11.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S11.png)

I got to discover the Sangoma communicates to AWS EC2 resources and the destination port in the EC2 instance cloud infrastructure is 6443. An outbound control channel to AWS cloud infrastructure with IP **52.4.138.215**.

Next I made findings on the port 5353

index=sysmon EventCode=3 app=*sangoma* dest_port=5353

We will see something interesting here, that this sangoma uses a mDNS to inquire for the presence of other Sangoma apps in the same local network. You the source IP as 224.0.0.251 and the destination of the traffic ends in actual live computers, with their IPs listed. The 10.6.12.2 IP happens to be an IP issued by a VPN used; it’s a safe IP here.

![S12.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S12.png)

![S14.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S14.png)

![S13.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S13.png)

For the random IPs we see with Sangoma, range 10000 - 20000, there’s an explanation for this.

[**CLICK HERE FOR SANGOMA OFFICIAL DOCUMENTATION FOR RECOGNIZED PORTS FOR COMMUNICATION**](https://sangomakb.atlassian.net/wiki/spaces/Switchvox/pages/307298328/Switchvox+-+Firewall+NAT+Checklist)

**index=sysmon EventCode=1 OR EventCode=3 app=*sangoma* | table Computer, DestinationHostname, DestinationIp, dest_port, transport**

![Screenshot 2026-10-12 200805.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/Screenshot_2026-10-12_200805.png)

![S15.png](SIEM%20Detection%20Engineering%20and%20Threat%20Hunting%20Case%20Study/S15.png)
