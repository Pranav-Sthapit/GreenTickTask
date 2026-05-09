import json

def log_reader(file):
    with open(file,"r") as file:
        line=file.readline()
        print(line)
        
        for line in file:
            line=line.replace("\n","\"")
            temp=line.split("\t")
            level=temp[0]
            if(level in ["Error","Warning","Critical"]):
                message=temp[5].upper()
                timestamp=temp[1]
                print(f"ALERT {level} MESSAGE:{message} DETECETD AT {timestamp}")
        

def log_reader_SIEM(file):
    failures=['error','warning','critical','login_failed','unauthorized_access','malicious activity detected']
    severity_level=4

    with open(file,'r') as f:
        data=json.load(f)
        
        for record in data:
            timestamp=record['timestamp']
            event_type=record['event_type'].lower()
            message=record['message'].upper()
            severity=record['severity']

            if(event_type in failures or severity>=severity_level):
                print(f"ALERT {event_type.upper()} : {message} DETECTED AT {timestamp}")


#log_reader('sys_logs_asses.txt')
#log_reader_SIEM('siem_logs.json')

filePath=input('Enter file path')
print("Choose the log reader format:")
print("1. Standard log reader\n 2. SIEM log reader")
choice=int(input(''))

if(choice==1):
    log_reader(filePath)
elif(choice==2):
    log_reader_SIEM(filePath)
else:
    print("Invalid format")
