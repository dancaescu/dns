import json,pathlib,time
import dns.dnssec,dns.flags,dns.message,dns.name,dns.query,dns.rcode,dns.rdatatype,dns.zone
ROOT=pathlib.Path('/fixtures');checks=[]
def check(n,condition=True):
 assert condition,n
 checks.append(n)
def ask(name,kind='A',do=True,tcp=False,payload=1232):
 q=dns.message.make_query(name,kind,use_edns=0,want_dnssec=do,payload=payload)
 return (dns.query.tcp if tcp else dns.query.udp)(q,'127.0.0.1',port=5353,timeout=5)
def validate(message,zone):
 keys={zone.origin:zone.get_rdataset(zone.origin,'DNSKEY')}
 count=0
 for section in [message.answer,message.authority]:
  for rr in section:
   if rr.rdtype in [dns.rdatatype.RRSIG,dns.rdatatype.OPT]:continue
   sig=next((r for r in section if r.name==rr.name and r.rdtype==dns.rdatatype.RRSIG and r.covers==rr.rdtype),None)
   assert sig is not None, 'No signature for '+str(rr)
   dns.dnssec.validate(rr,sig,keys);count+=1
 assert count>0
 return count
def cover(zone,name,kind):
 if kind=='NSEC':
  owners=sorted(n for n,node in zone.nodes.items() if node.get_rdataset(1,dns.rdatatype.NSEC))
  q=dns.name.from_text(name)
 else:
  param=zone.get_rdataset(zone.origin,'NSEC3PARAM')[0]
  owners=sorted(n for n,node in zone.nodes.items() if node.get_rdataset(1,dns.rdatatype.NSEC3))
  q=dns.name.from_text(dns.dnssec.nsec3_hash(name,param.salt,param.iterations,param.algorithm)+'.'+str(zone.origin))
 return max((n for n in owners if n<=q),default=owners[-1])
for origin,mode in [('signed.test.','NSEC'),('hashed.test.','NSEC3')]:
 zone=dns.zone.from_file(str(ROOT/(origin+'zone')),origin=origin,relativize=False)
 for name,kind in [('www','A'),('www','AAAA'),('txt','TXT'),('','MX'),('alias','A'),('chain','A'),('x.wild','A'),('','SOA'),('','DNSKEY')]:
  response=ask((name+'.' if name else '')+origin,kind)
  check(origin+name+'/'+kind+' successful',response.rcode()==dns.rcode.NOERROR)
  validate(response,zone);check(origin+name+'/'+kind+' cryptographically valid')
 for name,rcode in [('missing',dns.rcode.NXDOMAIN),('no-a',dns.rcode.NOERROR),('empty',dns.rcode.NOERROR),('badalias',dns.rcode.NXDOMAIN)]:
  response=ask(name+'.'+origin)
  check(origin+name+' negative status',response.rcode()==rcode)
  validate(response,zone)
  records=[r for r in response.authority if r.rdtype==dns.rdatatype.from_text(mode)]
  check(origin+name+' denial records present',bool(records))
  actual={r.name for r in records}
  query=('absent' if name=='badalias' else name)+'.'+origin
  check(origin+name+' denial covers query',cover(zone,query,mode) in actual)
  if rcode==dns.rcode.NXDOMAIN:check(origin+name+' wildcard denial included',cover(zone,'*.'+origin,mode) in actual)
 for do in [False,True,False,True]:
  response=ask('www.'+origin,do=do)
  check(origin+' cached DO '+str(do),any(r.rdtype==dns.rdatatype.RRSIG for r in response.answer)==do)
  check(origin+' EDNS response',response.edns==0 and bool(response.ednsflags & dns.flags.DO)==do)
 response=ask(origin,'DNSKEY',do=False);check(origin+' DNSKEY without DO',any(r.rdtype==dns.rdatatype.DNSKEY for r in response.answer) and not any(r.rdtype==dns.rdatatype.RRSIG for r in response.answer))
 response=ask('large.'+origin,payload=512);check(origin+' bounded UDP truncation',bool(response.flags & dns.flags.TC) and len(response.to_wire())<=512)
 response=ask('large.'+origin,tcp=True);validate(response,zone);check(origin+' full TCP answer',sum(len(r) for r in response.answer if r.rdtype==dns.rdatatype.A)==25)
 response=ask("a'quote."+origin);check(origin+' quoted query remains safe',response.rcode()==dns.rcode.NXDOMAIN)
for name,kind in [('www.plain.test.','A'),('alias.plain.test.','A'),('absent.plain.test.','A')]:
 response=ask(name,kind)
 check(name+' unsigned behavior preserved',not any(r.rdtype==dns.rdatatype.RRSIG for sec in [response.answer,response.authority] for r in sec))
response=ask('outside.invalid.')
check('Refused EDNS query has a valid single OPT response',response.rcode()==dns.rcode.REFUSED and response.edns==0)
print(json.dumps({'passed':len(checks),'checks':checks},indent=2))
