/* DNSSEC response adapter for the independently verified local projection.
 * Signatures and DNSSEC RDATA are already in wire format; never reconstruct a
 * signature from loosely related SQL columns. Ordinary resolution is unchanged.
 */
#include "named.h"
#include "dnssec-query.h"
#include <ctype.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

typedef struct {
    uint32_t id;
    char origin[256];
    int nsec3;
    unsigned int iterations;
    unsigned char salt[32];
    size_t saltlen;
} signed_zone;

static int lower_name(char *out, const char *name, const char *origin) {
    size_t n;
    if (!name || !*name || !strcmp(name,"@")) name=origin;
    if (!name || !*name) return 0;
    n=strlen(name);
    if (!n || n>253) return 0;
    if (name[n-1]=='.') snprintf(out,256,"%s",name);
    else if (origin && *origin) {
        if (n+strlen(origin)+1>254) return 0;
        snprintf(out,256,"%s.%s",name,origin);
    } else snprintf(out,256,"%s.",name);
    for (n=0;out[n];n++) out[n]=(char)tolower((unsigned char)out[n]);
    return 1;
}

static int load_zone(uint32_t id, signed_zone *z) {
    char query[512];SQL_RES *res;SQL_ROW row;
    memset(z,0,sizeof(*z));z->id=id;
    snprintf(query,sizeof(query),"SELECT s.origin,c.nsec_mode FROM soa s JOIN dnssec_config c ON c.zone_id=s.id WHERE s.id=%u AND c.dnssec_enabled=1",id);
    res=sql_query(sql,query,strlen(query));if(!res)return 0;
    row=sql_getrow(res,NULL);
    if(!row || !row[0] || !lower_name(z->origin,row[0],NULL)){sql_free(res);return 0;}
    z->nsec3=row[1] && !strcmp(row[1],"NSEC3");sql_free(res);
    if(z->nsec3) {
        size_t i;unsigned int byte;
        snprintf(query,sizeof(query),"SELECT iterations,salt FROM dnssec_nsec3 WHERE zone_id=%u AND valid_until>NOW() LIMIT 1",id);
        res=sql_query(sql,query,strlen(query));if(!res)return 0;
        row=sql_getrow(res,NULL);if(!row || !row[0]){sql_free(res);return 0;}
        z->iterations=(unsigned int)strtoul(row[0],NULL,10);
        if(z->iterations>150){sql_free(res);return 0;}
        if(row[1])for(i=0;row[1][i] && row[1][i+1] && z->saltlen<sizeof(z->salt);i+=2) {
            if(sscanf(row[1]+i,"%2x",&byte)!=1){sql_free(res);return 0;}
            z->salt[z->saltlen++]=(unsigned char)byte;
        }
        sql_free(res);
    }
    return 1;
}

static int duplicate_wire(RRLIST *list,const char *name,unsigned int type,const char *data,size_t len) {
    RR *r;for(r=list->head;r;r=r->next)if(r->rrtype==DNS_RRTYPE_RR) {
        MYDNS_RR *rr=r->rr;
        if(rr->type==type && !strcasecmp((char*)r->name,name) && rr->_data.len==len && !memcmp(rr->_data.value,data,len))return 1;
    }
    return 0;
}

static int append_wire(TASK *t,datasection_t section,uint32_t zone,const char *name,unsigned int type,const char *encoded,unsigned int ttl) {
    unsigned char data[8192];char presentation[16424];size_t n,at,i;int len;MYDNS_RR rr;
    static const char hex[]="0123456789abcdef";
    RRLIST *list=section==ANSWER?&t->an:section==AUTHORITY?&t->ns:&t->ar;
    if(!encoded || !(n=strlen(encoded)) || n%4 || n>10920)return 0;
    len=EVP_DecodeBlock(data,(const unsigned char*)encoded,(int)n);
    if(len<0)return 0;
    if(encoded[n-1]=='=')len--;if(n>1 && encoded[n-2]=='=')len--;
    if(len<=0 || len>(int)sizeof(data))return 0;
    /* The deployed opaque-record encoder expects RFC 3597 presentation data.
       Keep that contract instead of confusing binary data with a C string. */
    at=(size_t)snprintf(presentation,sizeof(presentation),"\\# %d ",len);
    for(i=0;i<(size_t)len;i++){presentation[at++]=hex[data[i]>>4];presentation[at++]=hex[data[i]&15];}
    presentation[at]=0;
    if(duplicate_wire(list,name,type,presentation,at))return 0;
    memset(&rr,0,sizeof(rr));rr.zone=zone;rr.type=type;rr.class=DNS_CLASS_IN;
    rr.ttl=ttl;rr._name=(char*)name;rr._data.value=presentation;rr._data.len=(uint16_t)at;
    rrlist_add(t,section,DNS_RRTYPE_RR,&rr,(char*)name);return 1;
}

static int signatures(TASK *t,datasection_t section,const signed_zone *z,const char *owner,const char *answer,unsigned int type) {
    char query[2048],normalized[256],type_filter[80]="";char *escaped;SQL_RES *res;SQL_ROW row;int count=0;
    if(!lower_name(normalized,owner,z->origin))return 0;
    escaped=sql_escstr(sql,normalized);if(!escaped)return 0;
    if(type)snprintf(type_filter,sizeof(type_filter)," AND rrset_type='%s'",mydns_qtype_str(type));
    snprintf(query,sizeof(query),"SELECT rrsig_data,LEAST(original_ttl,signature_expiration-UNIX_TIMESTAMP()) FROM dnssec_signatures WHERE zone_id=%u AND rrset_name='%s'%s AND signature_inception<=UNIX_TIMESTAMP() AND signature_expiration>UNIX_TIMESTAMP() LIMIT 20",z->id,escaped,type_filter);
    RELEASE(escaped);res=sql_query(sql,query,strlen(query));if(!res)return 0;
    while((row=sql_getrow(res,NULL)))if(row[0] && row[1])count+=append_wire(t,section,z->id,answer,DNS_QTYPE_RRSIG,row[0],(unsigned int)strtoul(row[1],NULL,10));
    sql_free(res);return count;
}

static int special_records(TASK *t,datasection_t section,const signed_zone *z,const char *owner,unsigned int type,int with_signature) {
    char query[2048],normalized[256];char *escaped;SQL_RES *res;SQL_ROW row;int count=0;
    if(!lower_name(normalized,owner,z->origin))return 0;
    escaped=sql_escstr(sql,normalized);if(!escaped)return 0;
    snprintf(query,sizeof(query),"SELECT rdata,LEAST(original_ttl,TIMESTAMPDIFF(SECOND,NOW(),valid_until)) FROM dnssec_wire_records WHERE zone_id=%u AND owner_name='%s' AND rrtype=%u AND valid_until>NOW()",z->id,escaped,type);
    RELEASE(escaped);res=sql_query(sql,query,strlen(query));if(!res)return 0;
    while((row=sql_getrow(res,NULL)))if(row[0] && row[1])count+=append_wire(t,section,z->id,normalized,type,row[0],(unsigned int)strtoul(row[1],NULL,10));
    sql_free(res);
    if(count && with_signature)signatures(t,section,z,normalized,normalized,type);
    return count;
}

/* Canonical DNSSEC name ordering: labels are compared from the root outward. */
static size_t name_key(const char *name,unsigned char *key) {
    char copy[256],*labels[128],*p;size_t count=0,len=0,i,n;
    if(!lower_name(copy,name,NULL))return 0;
    p=copy;while(*p && count<128){labels[count++]=p;p=strchr(p,'.');if(!p)break;*p++=0;}
    for(i=count;i>0;i--){n=strlen(labels[i-1]);if(n>63 || len+n+1>255)return 0;memcpy(key+len,labels[i-1],n);len+=n;key[len++]=0;}
    return len;
}
static void to_hex(const unsigned char *in,size_t len,char *out) {
    static const char h[]="0123456789abcdef";size_t i;
    for(i=0;i<len;i++){out[i*2]=h[in[i]>>4];out[i*2+1]=h[in[i]&15];}out[len*2]=0;
}
static size_t proof_key(const signed_zone *z,const char *name,unsigned char *key) {
    unsigned char wire[256],digest[SHA_DIGEST_LENGTH],input[SHA_DIGEST_LENGTH+32];
    char copy[256],*p,*dot;size_t used=0,n,i;unsigned int acc=0,bits=0;size_t out=0;
    static const char alphabet[]="0123456789ABCDEFGHIJKLMNOPQRSTUV";
    if(!z->nsec3)return name_key(name,key);
    if(!lower_name(copy,name,NULL))return 0;
    p=copy;while(*p){dot=strchr(p,'.');if(!dot)return 0;n=(size_t)(dot-p);if(n>63 || used+n+1>255)return 0;wire[used++]=(unsigned char)n;memcpy(wire+used,p,n);used+=n;p=dot+1;}
    wire[used++]=0;
    {SHA_CTX ctx;SHA1_Init(&ctx);SHA1_Update(&ctx,wire,used);SHA1_Update(&ctx,z->salt,z->saltlen);SHA1_Final(digest,&ctx);}
    for(i=0;i<z->iterations;i++){memcpy(input,digest,SHA_DIGEST_LENGTH);memcpy(input+SHA_DIGEST_LENGTH,z->salt,z->saltlen);SHA1(input,SHA_DIGEST_LENGTH+z->saltlen,digest);}
    for(i=0;i<SHA_DIGEST_LENGTH;i++){acc=(acc<<8)|digest[i];bits+=8;while(bits>=5){bits-=5;key[out++]=(unsigned char)alphabet[(acc>>bits)&31];}}
    return out;
}

/* Lookup a denial record either exactly or immediately before a canonical key. */
static int proof_owner(const signed_zone *z,const char *name,int exact,char *owner) {
    unsigned char key[256];char hex[513],query[2048];size_t len=proof_key(z,name,key);SQL_RES *res;SQL_ROW row;unsigned int type=z->nsec3?50:47;int found=0;
    if(!len)return 0;to_hex(key,len,hex);
    snprintf(query,sizeof(query),"SELECT owner_name FROM dnssec_wire_records WHERE zone_id=%u AND rrtype=%u AND valid_until>NOW() AND owner_key%sUNHEX('%s') ORDER BY owner_key DESC LIMIT 1",z->id,type,exact?"=":"<=",hex);
    res=sql_query(sql,query,strlen(query));if(!res)return 0;
    row=sql_getrow(res,NULL);if(row && row[0]){snprintf(owner,256,"%s",row[0]);found=1;}sql_free(res);
    if(!found && !exact) {
        snprintf(query,sizeof(query),"SELECT owner_name FROM dnssec_wire_records WHERE zone_id=%u AND rrtype=%u AND valid_until>NOW() ORDER BY owner_key DESC LIMIT 1",z->id,type);
        res=sql_query(sql,query,strlen(query));if(!res)return 0;row=sql_getrow(res,NULL);
        if(row && row[0]){snprintf(owner,256,"%s",row[0]);found=1;}sql_free(res);
    }
    return found;
}
/* An empty non-terminal exists even though it has no ordinary RRset.  The
 * legacy resolver reports NXDOMAIN for it; use the verified denial chain to
 * distinguish that case without consulting uncommitted signing input. */
static int signed_name_exists(const signed_zone *z,const char *name) {
    char owner[256],normalized[256],query[2048];char *escaped;SQL_RES *res;int found;
    if(proof_owner(z,name,1,owner))return 1;
    if(z->nsec3 || !lower_name(normalized,name,NULL))return 0;
    escaped=sql_escstr(sql,normalized);if(!escaped)return 0;
    snprintf(query,sizeof(query),"SELECT 1 FROM dnssec_wire_records WHERE zone_id=%u AND rrtype=47 AND valid_until>NOW() AND RIGHT(owner_name,LENGTH('%s')+1)=CONCAT('.','%s') LIMIT 1",z->id,escaped,escaped);
    RELEASE(escaped);res=sql_query(sql,query,strlen(query));if(!res)return 0;
    found=sql_getrow(res,NULL)!=NULL;sql_free(res);return found;
}
static void denial(TASK *t,const signed_zone *z,const char *qname,int nonexistent,int wildcard_answer) {
    char name[256],owner[256],closest[256],next[256]="",wildcard[256];char *p;unsigned int type=z->nsec3?50:47;
    if(!lower_name(name,qname,NULL))return;
    if(strlen(name)<strlen(z->origin) || strcasecmp(name+strlen(name)-strlen(z->origin),z->origin) ||
       (strlen(name)>strlen(z->origin) && name[strlen(name)-strlen(z->origin)-1]!='.'))return;
    p=name;
    while(*p) {
        if(proof_owner(z,p,1,owner)){snprintf(closest,sizeof(closest),"%s",p);break;}
        snprintf(next,sizeof(next),"%s",p);p=strchr(p,'.');if(!p || !p[1])return;p++;
    }
    if(!*p)return;
    if(z->nsec3)special_records(t,AUTHORITY,z,owner,type,1);
    if(proof_owner(z,name,0,owner))special_records(t,AUTHORITY,z,owner,type,1);
    if(z->nsec3 && *next && proof_owner(z,next,0,owner))special_records(t,AUTHORITY,z,owner,type,1);
    if((nonexistent || (!wildcard_answer && strcmp(name,closest))) && strlen(closest)+2<sizeof(wildcard)) {
        snprintf(wildcard,sizeof(wildcard),"*.%s",closest);
        if(proof_owner(z,wildcard,0,owner))special_records(t,AUTHORITY,z,owner,type,1);
    }
}

static void sign_section(TASK *t,RRLIST *list,datasection_t section) {
    RR *r,*last=list->tail;for(r=list->head;r;r=r->next) {
        signed_zone z;unsigned int type;uint32_t zone;const char *owner;char original[256];int wild=0;
        if(r->rrtype==DNS_RRTYPE_SOA){MYDNS_SOA *s=r->rr;zone=s->id;type=DNS_QTYPE_SOA;owner=s->origin;}
        else {MYDNS_RR *rr=r->rr;zone=rr->zone;type=rr->type;owner=MYDNS_RR_NAME(rr);wild=owner && owner[0]=='*';}
        if(type!=DNS_QTYPE_RRSIG && load_zone(zone,&z) && lower_name(original,owner,z.origin)) {
            signatures(t,section,&z,original,(char*)r->name,type);
            if(wild && section==ANSWER)denial(t,&z,(char*)r->name,0,1);
        }
        if(r==last)break;
    }
}

void dnssec_prepare_response(TASK *t) {
    signed_zone z;RR *r;uint32_t zone=t->zone;int wants,negative=0;
    char negative_name[256];snprintf(negative_name,sizeof(negative_name),"%s",t->qname);
    if(!dnssec_enabled || !sql || !t->hdr.aa)return;
    /* A CNAME can change t->zone. The SOA accompanying a negative answer is
       the authoritative zone for that negative proof. */
    for(r=t->ns.head;r;r=r->next)if(r->rrtype==DNS_RRTYPE_SOA){zone=((MYDNS_SOA*)r->rr)->id;negative=1;break;}
    for(r=t->an.head;r;r=r->next)if(r->rrtype==DNS_RRTYPE_RR && ((MYDNS_RR*)r->rr)->type==DNS_QTYPE_CNAME) {
        signed_zone source;MYDNS_RR *rr=r->rr;
        if(load_zone(rr->zone,&source))lower_name(negative_name,(char*)MYDNS_RR_DATA_VALUE(rr),source.origin);
    }
    if(!zone || !load_zone(zone,&z))return;
    if(t->hdr.rcode==DNS_RCODE_NXDOMAIN && signed_name_exists(&z,negative_name))
        t->hdr.rcode=DNS_RCODE_NOERROR;
    wants=t->dnssec_do;
    if(t->qtype==DNS_QTYPE_RRSIG && signatures(t,ANSWER,&z,t->qname,t->qname,0)) {
        t->hdr.rcode=DNS_RCODE_NOERROR;rrlist_free(&t->ns);negative=0;
    }
    if(t->qtype==DNS_QTYPE_DNSKEY || t->qtype==DNS_QTYPE_NSEC3PARAM || t->qtype==DNS_QTYPE_NSEC || t->qtype==DNS_QTYPE_NSEC3) {
        if(special_records(t,ANSWER,&z,t->qname,t->qtype,wants)) {
            t->hdr.rcode=DNS_RCODE_NOERROR;rrlist_free(&t->ns);negative=0;
        }
    }
    if(!wants)return;
    sign_section(t,&t->an,ANSWER);sign_section(t,&t->ns,AUTHORITY);
    if(negative || t->an.size==0 || t->hdr.rcode==DNS_RCODE_NXDOMAIN)denial(t,&z,negative_name,t->hdr.rcode==DNS_RCODE_NXDOMAIN,0);
}

static unsigned int read16(const unsigned char *p) {return ((unsigned int)p[0]<<8)|p[1];}
static int skip_name(const unsigned char *data,size_t length,size_t *offset) {
    size_t labels=0;
    while(*offset<length && labels++<128) {
        unsigned int n=data[(*offset)++];
        if(!n)return 1;
        if((n&0xc0)==0xc0) {
            if(*offset>=length || (((n&0x3f)<<8)|data[*offset])>=length)return 0;
            (*offset)++;return 1;
        }
        if(n>63 || n>length-*offset)return 0;
        *offset+=n;
    }
    return 0;
}
int dnssec_parse_query(TASK *t,const unsigned char *data,size_t length) {
    size_t offset=12;unsigned int qd,an,ns,ar,i;
    t->edns_present=0;t->dnssec_do=0;t->edns_udp_size=512;
    if(length<12)return -1;
    qd=read16(data+4);an=read16(data+6);ns=read16(data+8);ar=read16(data+10);
    for(i=0;i<qd;i++){if(!skip_name(data,length,&offset) || length-offset<4)return -1;offset+=4;}
    for(i=0;i<an+ns+ar;i++) {
        unsigned int type,rdlen;
        if(!skip_name(data,length,&offset) || length-offset<10)return -1;
        type=read16(data+offset);rdlen=read16(data+offset+8);
        if(rdlen>length-offset-10)return -1;
        if(i>=an+ns && type==DNS_QTYPE_OPT) {
            if(t->edns_present || data[offset+5]!=0)return -1;
            t->edns_present=1;t->dnssec_do=(read16(data+offset+6)&0x8000)!=0;
            t->edns_udp_size=read16(data+offset+2);
            if(t->edns_udp_size<512)t->edns_udp_size=512;
            if(t->edns_udp_size>DNS_MAXPACKETLEN_UDP)t->edns_udp_size=DNS_MAXPACKETLEN_UDP;
        }
        offset+=10+rdlen;
    }
    return 0;
}
