import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import time

firstUrl=input("Enter the url")

visited=set()
tovisit=[firstUrl]

security_headers=(
    'X-Content-Type-Options',
    'Strict-TransportSecurity',
    'Content-Security-Policy'
)

allowed_methods=(
    "POST",
    "GET",
    "PUT",
    "DELETE"
)

server_version="guicorn/19.0.0"

def compare_versions(current_version,used_version):
    name,version=current_version.split("/")
    version_array=version.split(".")

    if "/" not in used_version:
        return f"software version hidden for {used_version}".upper()
     
    used_name,used_version=used_version.split("/")
    used_version_array=used_version.split(".")
    
    for i,j in zip(version_array,used_version_array):
        if(int(j)<int(i)):
            return f"outdated software version detected use {current_version} or above : currently used {used_version}".upper()




def crawl(url):
    if(url in visited):
        return
    visited.add(url)

    crawl_response={
        "MISSING_HTTP_SECURITY_HEADERS":[],
        "VERSION_ISSUE":[],
        "FORM_ISSUE":[]
    }

    try:
        response=requests.get(url)
        headers=response.headers
        body=BeautifulSoup(response.text,'html.parser')
        header_key_list=list(headers.keys())

        #header finding
        for header_key in security_headers:
            if(header_key not in header_key_list):
                crawl_response["MISSING_HTTP_SECURITY_HEADERS"].append(header_key)

        #version issue
        if "Server" not in header_key_list:
            crawl_response["VERSION_ISSUE"].append("Software Version Hidden".upper())
        else:
            server_version_temp=headers["Server"]
            crawl_response["VERSION_ISSUE"].append(compare_versions(server_version,server_version_temp))

        #form security issues
        forms=body.find_all("form")

        for form in forms:
            id=form.get("id")
            action=form.get("action")
            method=form.get("method")

            if not id:
                crawl_response["FORM_ISSUE"].append("ID : missing id attribute".upper())
            else:
                crawl_response["FORM_ISSUE"].append(f"ID : {id}")

            if not action:
                crawl_response["FORM_ISSUE"].append("ACTION : missing action attribute".upper())
            else:
                crawl_response["FORM_ISSUE"].append(f"ACTION : {action}")

            if not method:
                crawl_response["FORM_ISSUE"].append("METHOD : missing method attribute".upper())
            elif method.upper() not in allowed_methods:
                crawl_response["FORM_ISSUE"].append(f"METHOD : Warning Method {method} is used in form which is not allowed".upper())
            else:
                crawl_response["FORM_ISSUE"].append(f"METHOD : {method}")

        
        next_urls=body.find_all("a")
        for tag in next_urls:
            href=tag.get("href")
            if not href:
                continue
            
            full_url=urljoin(url,href)
            if full_url not in visited:
                tovisit.append(full_url)

    except Exception as e:
        print('Error', e)


    print(f"VULNERABILITY SCAN REPORT FOR {url}:")
    for key,value in crawl_response.items():
        print("\t",key)
        if value:
            for val in value:
                print("\t\t",val)
        else:
            print("\t\tNo Threats")


    


while tovisit:
    url = tovisit.pop(0)
    crawl(url)
    time.sleep(2)
