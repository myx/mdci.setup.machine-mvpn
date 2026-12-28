# mvpn-radius-users.awk - takes the logins of the manager. Exits 1 at the first line that is not
# empty, not a login with a hyphen in its name, and not one of the named reply values of a login.
BEGIN { quoted = "\"[^\"\\\\%[:cntrl:]]*\"" ; }
$0 == "" { next ; }
$0 ~ "^[A-Za-z0-9][A-Za-z0-9._@-]* (Cleartext-Password := " quoted "|Auth-Type := Reject)$" && $1 ~ /-/ { inLogin = 1 ; next ; }
inLogin && $0 ~ "^ +(Cleartext-Password|Framed-Ipv6-Address|Framed-Ip-Address|Framed-Ip-Netmask|Dns-Server-Ipv6-Address|Ms-Primary-Dns-Server|Ms-Secondary-Dns-Server|Blocked-At) := " quoted ",?$" { next ; }
inLogin && /^ +Blocked := (True|False),?$/ { next ; }
{ exit 1 ; }
