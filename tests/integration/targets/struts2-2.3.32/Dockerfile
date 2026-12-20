# Struts 2.3.32 is the first 2.3 release that fixes S2-045 (CVE-2017-5638).
# Same upload app as vulhub/struts2:2.3.30, with only the library version changed.
FROM vulhub/struts2:2.3.30

RUN sed -i '/struts2-core/,/<\/dependency>/ s/2.3.30/2.3.32/' /usr/src/pom.xml \
    && mvn -f /usr/src/pom.xml -B compile jetty:help

EXPOSE 8080

CMD ["mvn", "jetty:run"]
