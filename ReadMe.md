- The log_reader is a simple console based app that will ask for the file path, then if it has access to path it will
  proceed to scan the log file and filter the errors or warning messages from file and display them in propert format

- The web_crawler is also a simple console based app that will ask for url of web page and proceed to crawl the entire 
  page find the vulnerabilities and then crawl to other links that page will reference to.



- Steps to run file

    - Download the files from the github repository and make sure to have python installed with global environment path

    1. To run the log reader do following:
        - just run the file using cmd command "python log_reader.py"

    2. To run web crawler:
        - required python libraries "requests, beautifulsoup, urllib"
        - after the dependencies are installed just run python file in cmd as "python web_crawler.py"

- Limitations

    1. The log reader is only able to read the SIEM and windows system log format.
    2. The web crawler can only find vulnerabilities according to the header fields of a page and the presence of tags of body. 
