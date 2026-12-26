# Go-Knocking Forward Auth

Go-Knocking is a forward authentication service that blocks all IPs by default.
Knock on the door via an authenticated request and your IP is temporarily whitelisted.
Like port-knocking but for your reverse proxy.

> Based on [FarisZR/knocker](https://github.com/FarisZR/knocker), implemented from scratch
> in Go with the aim of generating a single binary container image
> with minimum attack surface, and apply changes to the design.

## Design changes

- Whitelist persistence does not use JSON files, instead, it relies on [etcd-io/bbolt](https://github.com/etcd-io/bbolt) "_An embedded key/value database for Go_".
- Don't reinvent the wheel, delegate to battletested [Gin Gonic](https://github.com/gin-gonic/gin) framework, including Trusted Proxies and CORS configuration.
- Rate limiting is delegated to the [time/rate](golang.org/x/time/rate) library.
- Focus on the Forward Auth design, leave out the FirewallD integration
- Return 403 Forbidden instead of 401 to avoid apps to auto-logout users
- TODO: option to return 302 to redirect to knocking frontend (test how apps handle it)
- TODO: protect API Keys by not leaving them in cleartext in the configuration file
- TODO: provide command to generate hashed api keys
- TODO: embed the frontend web app to avoid relying on third party pages
- TODO: check custom header on /verify so apps that allow custom headers (e.g. immich) can perform auto-knocking
- TODO: define scopes for API keys to allow more actions and personalisation for each key


## How it works

In reverse proxies, a _Forward Auth_ is a middleware that receives a copy of the request before the final service, and decides if the handling should continue. Usually, a redirection to a login page is returned in case of failure, or a 403 Forbidden.

With Go-Knocking, the authentication is based on whitelisted IPs that successfully _knocked the door_ beforehand (using a secret API Key).


Basic sequence diagram of how Forward-Auth works with Go-Knocking:

```mermaid
sequenceDiagram
    participant User
    participant Proxy as Reverse proxy
    participant Go-Knocking
    participant Service as Protected Service

    User->>Proxy: HTTP request to protected service
    Proxy->>Go-Knocking: [Forward-Auth] GET /verify
    Go-Knocking-->>Go-Knocking: check always_allowed_ips / excluded_paths / whitelist
    alt IP not whitelisted
        Go-Knocking-->>Proxy: 401 Unauthorized
        Proxy-->>User: 401 Unauthorized*
    else IP whitelisted
        Go-Knocking-->>Proxy: 200 OK
        Proxy->>Service: forward request
        Service-->>Proxy: 200 OK
        Proxy-->>User: 200 OK
    end

    Note over User,Go-Knocking: Performing a "knock" (to add whitelist entry)
    User->>Go-Knocking: POST /knock (X-Api-Key, optional ip_address, ttl)
    Go-Knocking->>Go-Knocking: validate API key
    Go-Knocking->>Go-Knocking: calculate effective TTL
    Go-Knocking->>Go-Knocking: update whitelist.db with expiry
    Go-Knocking-->>User: 200 OK (whitelisted_entry, expires_at, expires_in_seconds)
```

\* To avoid apps auto-unlogging a user on a 401 response, you could overwrite this response in you reverse proxy to return a 403 Forbidden instead, like Crowdsec Bouncer does.

### Multiple Forward Auths

(Tested in Caddy) You can chain multiple forward-auths so your user has to be authorised both by **IP Whitelist** and **user+password+2FA**:

```mermaid
sequenceDiagram
    participant User
    participant Proxy as Reverse proxy
    participant Go-Knocking
    participant Authelia
    participant Service as Protected Service

    User->>Proxy: HTTP request to protected service
    Proxy->>Go-Knocking: [Forward-Auth] GET /verify
    Go-Knocking-->>Go-Knocking: check always_allowed_ips / excluded_paths / whitelist
    alt IP not whitelisted
        Go-Knocking-->>Proxy: 401 Unauthorized
        Proxy-->>User: 401 Unauthorized*
    else IP whitelisted
        Go-Knocking-->>Proxy: 200 OK
        Proxy->>Authelia: [Forward-Auth] /api/authz/forward-auth
        
        Note over User,Authelia: Redirect to Authelia for login
        Authelia-->>Proxy: 302 Found - Location https://authelia.example.com/?rd=https%3A%2F%2Fservice.example.com
        Proxy-->>User: 302 Found
        
        Note over User,Authelia: Login with Authelia
        User->>Proxy: HTTP request to Authelia Login
        Proxy->>Go-Knocking: [Forward-Auth] GET /verify
        Go-Knocking-->>Proxy: 200 OK
        Proxy->>Authelia: Login ...
        Authelia-->>Proxy: 200 OK
        Proxy-->>User: 200 OK

        Note over User,Authelia: Try again service after Authelia login

         User->>Proxy: HTTP request to protected service
        Proxy->>Go-Knocking: [Forward-Auth] GET /verify
        Go-Knocking-->>Proxy: 200 OK
        Proxy->>Authelia: [Forward-Auth] /api/authz/forward-auth
        Authelia-->>Proxy: 200 OK
        Proxy-->>Service: forward request
        Service-->>Proxy: 200 OK
        Proxy-->>User: 200 OK

    end
```


## Deployment

TODO: compose.yaml and configuration file

## Reverse Proxy example configuration (Caddy)

TODO: sample Caddyfile


## Security notes

**IP Whitelisting is not a substitute for good authentication systems**: do not rely on matching an IP
to a user identity. Use proper authentication and authorization for that. And never forget MFA.

**A VPN is stronger**: this is just an extra layer to reduce noise in your system. Just a little help to
keep your ports open while trying to block most of the unwanted connections from the Internet.

**Combine with other security tools**: you can combine this with other security tools like Fail2Ban, 
Crowdsec and other forward-auth systems (e.g. Authelia) to protect your services from external connections.

**Balance the TTL beween convenience and exposure**: IPs can be reassigned, and NAT and CG-NAT exist.
For IPv4 NAT is convenient so you can allow your TV via your phone in the same Wi-Fi, but it allows all
devices in that local network. Your users may as well be behind CG-NAT, so them opening their public IP
also opens all the other people sharing it. All of this is still a smaller footprint than the entire
Internet, or Geoblocking all but your country.


## Why Go-Knocking

During the increase of AI cibersecurity attacks, I was looking for ways to secure my self-hosted services,
but without limiting my friends and familly to use them like they used to.

In summary, forward-auth (e.g. Authelia), mTLS and VPN don't work well with smart TVs and/or mobile apps.
Geoblocking was not enough for me, I have friends in many countries, there are many edge-cases, and the allowed
IPs would still be too many. Whitelisting IPs by hand is non-feasable either.

I searched for port-knocking related projects, but looking for integrations with things like fail2ban or crowdsec,
so they could work with my current stack.
And then I found FarisZR's Knocker project, based on the idea of forward-auth: it was very user-friendly to use, 
and easy to setup with my Caddyfile. It was also compatible with existing forward-auths (you can chain multiple
ones in Caddy), so it's just an extra piece on my setup, adding to the whole, not substituting anything else.

Nonetheless, the project is fully vibecoded in python, requiring a Dockerfile with many dependencies, and reimplements many things
that could be handled by battle-tested libraries. Also, history shows that vibecoded projects don't usually get long time maintenance.
For such a key service in the security of my services, I wanted more.

That is why I took the API and configuration from the project as a starting point, and reimplemented from scratch in Go,
making some changes along the way. The aim is to be as simple as possible, so you can review it quickly,
and deploy with minimum attack surface, but keeping the ease of use.
