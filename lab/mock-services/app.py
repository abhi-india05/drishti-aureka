from fastapi import FastAPI, Response, Request
from fastapi.responses import PlainTextResponse, JSONResponse

app = FastAPI(
    title="Demo Bank Partner API Gateway",
    version="2.1.0",
    description="Unified REST, GraphQL, SOAP & Mock Internet fixture service for Drishti Lab",
)

@app.get("/v1/health", tags=["Health"])
def v1_health():
    return {"status": "ok", "version": "1.0", "service": "demobank-api"}

@app.get("/v2/accounts", tags=["Accounts"])
def v2_accounts(request: Request):
    if not request.headers.get("Authorization"):
        return JSONResponse(status_code=401, content={"detail": "Bearer token required"})
    return {"accounts": [{"id": "ACC-001", "type": "savings"}]}

@app.get("/internal/export", include_in_schema=False)
def internal_export():
    return {"warning": "undocumented_unauthenticated_export", "records_sample": 3}

@app.post("/graphql", include_in_schema=False)
async def graphql_endpoint(request: Request):
    body = await request.json()
    query = body.get("query", "")
    if "__schema" in query:
        return {
            "data": {
                "__schema": {
                    "types": [
                        {"name": "Query", "fields": [{"name": "customer"}, {"name": "loanApplications"}]},
                        {"name": "Customer", "fields": [{"name": "id"}, {"name": "kycStatus"}]},
                    ]
                }
            }
        }
    return {"data": {"customer": {"id": "CUST-42", "kycStatus": "VERIFIED"}}}

WSDL_XML = '''<?xml version="1.0" encoding="UTF-8"?>
<definitions name="CoreBankingSOAP"
  targetNamespace="http://api.demobank.test/soap"
  xmlns="http://schemas.xmlsoap.org/wsdl/"
  xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
  <portType name="CoreBankingPortType">
    <operation name="GetAccountBalance"/>
    <operation name="InitiateNEFTTransfer"/>
  </portType>
  <service name="CoreBankingSOAPService"/>
</definitions>'''

@app.get("/service", include_in_schema=False)
def soap_wsdl(wsdl: str = ""):
    return Response(content=WSDL_XML, media_type="application/xml")

@app.get("/cdn/analytics-widget.js", include_in_schema=False)
def cdn_analytics():
    return PlainTextResponse(
        "// Third-party analytics widget served without SRI\n"
        "window.__vendorAnalytics = { vendor: 'VendorAnalyticsCDN', api: 'http://api.demobank.test:8001/internal/export' };",
        media_type="application/javascript",
    )

@app.get("/cdn/jquery-3.4.1.min.js", include_in_schema=False)
def cdn_jquery():
    return PlainTextResponse(
        "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */\nwindow.jQuery = { fn: { jquery: '3.4.1' } };",
        media_type="application/javascript",
    )

@app.get("/mock/ct", include_in_schema=False)
def mock_ct_logs():
    return [
        {"common_name": "www.demobank.test", "name_value": "www.demobank.test\nnetbanking.demobank.test\nkyc-partner.demobank.test", "issuer_name": "O=Demo Bank Ltd"},
        {"common_name": "uat.demobank.test", "name_value": "uat.demobank.test\ndev.demobank.test\nqa.demobank.test", "issuer_name": "O=Demo Bank NonProd"},
        {"common_name": "api.demobank.test", "name_value": "api.demobank.test", "issuer_name": "O=Demo Bank Ltd"},
        {"common_name": "legacy.demobank.test", "name_value": "legacy.demobank.test", "issuer_name": "O=Demo Bank Ltd"},
        {"common_name": "ssh.demobank.test", "name_value": "ssh.demobank.test", "issuer_name": "O=Demo Bank Ltd"},
        {"common_name": "promo.demobank.test", "name_value": "promo.demobank.test", "issuer_name": "O=Demo Bank Ltd"},
        {"common_name": "docs.demobank.test", "name_value": "docs.demobank.test", "issuer_name": "O=Demo Bank Ltd"},
        {"common_name": "demobank-offers.external.test", "name_value": "demobank-offers.external.test", "issuer_name": "O=Parked Domains LLC"},
    ]

@app.get("/mock/rdap/{domain}", include_in_schema=False)
def mock_rdap(domain: str):
    if domain.endswith("demobank.test"):
        return {"ldhName": domain, "registrant": "Demo Bank Ltd", "asn": "AS64512", "as_org": "DemoBank-AS-IN"}
    return {"ldhName": domain, "registrant": "Parked Domains LLC", "asn": "AS65001", "as_org": "Generic-Hosting-AS"}
