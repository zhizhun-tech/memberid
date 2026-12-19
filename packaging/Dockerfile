FROM scratch AS runtime
COPY third_party /usr/share/memberid/third_party
COPY BUILDINFO /usr/share/memberid/BUILDINFO
COPY release.json /usr/share/memberid/release.json
USER 65532:65532

FROM runtime AS identity
COPY components/memberid-identity /opt/memberid/memberid-identity
EXPOSE 8080
ENTRYPOINT ["/opt/memberid/memberid-identity/memberid-identity"]
CMD ["--directory", "/etc/memberid-identity", "--listen", "0.0.0.0:8080", "--allow-private-listen"]

FROM runtime AS management
COPY components/memberid-management /opt/memberid/memberid-management
EXPOSE 8081
ENTRYPOINT ["/opt/memberid/memberid-management/memberid-management"]
CMD ["--directory", "/etc/memberid-management", "--listen", "0.0.0.0:8081", "--allow-private-listen"]

FROM runtime AS bff
COPY components/memberid-admin-portal-bff /opt/memberid/memberid-admin-portal-bff
EXPOSE 8083
ENTRYPOINT ["/opt/memberid/memberid-admin-portal-bff/memberid-admin-portal-bff"]
CMD ["--directory", "/etc/memberid-portal", "--listen", "0.0.0.0:8083", "--allow-private-listen"]

FROM runtime AS workstation
COPY components/memberid /opt/memberid/memberid
ENTRYPOINT ["/opt/memberid/memberid/memberid"]

FROM runtime AS operator
COPY components/memberid-operator /opt/memberid/memberid-operator
ENTRYPOINT ["/opt/memberid/memberid-operator/memberid-operator"]

# Export to the chosen static host. There is no fourth application listener.
FROM scratch AS portal
COPY components/memberid-admin-portal /

# The complete distribution starts Identity by default. Select any other
# program by its component path when running the same image.
FROM runtime AS distribution
COPY components /opt/memberid
LABEL org.opencontainers.image.title="MemberID" \
      org.opencontainers.image.description="Self-hosted OpenID Connect with independent organization Member identities"
EXPOSE 8080
ENTRYPOINT ["/opt/memberid/memberid-identity/memberid-identity"]
CMD ["--directory", "/etc/memberid-identity", "--listen", "0.0.0.0:8080", "--allow-private-listen"]
