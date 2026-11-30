FROM alpine:3.23
ARG PANEL_ARCH=amd64
RUN apk add --no-cache ca-certificates iproute2 tzdata
COPY dist/daed-next-linux-${PANEL_ARCH} /usr/bin/daed-next
COPY dist/core/dae-linux-${PANEL_ARCH} /usr/bin/dae
COPY dist/core/geoip.dat dist/core/geosite.dat /usr/share/dae/
COPY dist/core/DAE-LICENSE dist/core/CORE-NOTICE.txt dist/core/dae-source.tar.gz LICENSE /usr/share/doc/daestudio/
RUN chmod 755 /usr/bin/dae /usr/bin/daed-next
VOLUME ["/etc/dae"]
EXPOSE 2023
ENTRYPOINT ["/usr/bin/daed-next"]
CMD ["-listen","127.0.0.1:2023","-data","/etc/dae/daed-next","-config","/etc/dae/config.dae","-dae-bin","/usr/bin/dae"]
