/* LSB Image Steganography - educational C project
 * Supports uncompressed 24-bit BMP carrier images.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#define MAGIC "#*"
#define MAGIC_LEN 2
#define HEADER_META_LEN 10 /* magic(2) + extension(4) + file size(4) */

static uint32_t read_le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void write_le32(unsigned char *p, uint32_t v) {
    p[0]=(unsigned char)v; p[1]=(unsigned char)(v>>8); p[2]=(unsigned char)(v>>16); p[3]=(unsigned char)(v>>24);
}
static unsigned char *read_file(const char *path, size_t *size) {
    FILE *f=fopen(path,"rb"); if(!f){perror(path); return NULL;}
    if(fseek(f,0,SEEK_END)!=0){fclose(f);return NULL;} long n=ftell(f);
    if(n<0 || fseek(f,0,SEEK_SET)!=0){fclose(f);return NULL;}
    unsigned char *buf=(unsigned char*)malloc((size_t)n ? (size_t)n : 1);
    if(!buf){fclose(f);return NULL;}
    if(fread(buf,1,(size_t)n,f)!=(size_t)n){fprintf(stderr,"Error reading %s\n",path);free(buf);fclose(f);return NULL;}
    fclose(f); *size=(size_t)n; return buf;
}
static int write_file(const char *path,const unsigned char *data,size_t size) {
    FILE *f=fopen(path,"wb"); if(!f){perror(path);return 0;}
    int ok=fwrite(data,1,size,f)==size;
    if(fclose(f)!=0) ok=0;
    if(!ok) fprintf(stderr,"Error writing %s\n",path);
    return ok;
}
static int bmp_info(const unsigned char *bmp,size_t size,size_t *pixel_offset) {
    if(size<54 || bmp[0]!='B' || bmp[1]!='M'){fprintf(stderr,"Error: carrier is not a valid BMP file.\n");return 0;}
    uint32_t off=read_le32(bmp+10), dib=read_le32(bmp+14);
    uint16_t planes=(uint16_t)(bmp[26] | (bmp[27]<<8));
    uint16_t bpp=(uint16_t)(bmp[28] | (bmp[29]<<8));
    uint32_t compression=read_le32(bmp+30);
    if(dib<40 || planes!=1 || bpp!=24 || compression!=0){
        fprintf(stderr,"Error: only uncompressed 24-bit BMP images are supported.\n");return 0;
    }
    if(off>=size){fprintf(stderr,"Error: invalid BMP pixel-data offset.\n");return 0;}
    *pixel_offset=off; return 1;
}
static void embed_bytes(unsigned char *carrier,size_t offset,const unsigned char *data,size_t n) {
    size_t bit=0;
    for(size_t i=0;i<n;i++) for(int b=7;b>=0;b--,bit++)
        carrier[offset+bit]=(unsigned char)((carrier[offset+bit]&0xFE)|((data[i]>>b)&1));
}
static void extract_bytes(const unsigned char *carrier,size_t offset,unsigned char *data,size_t n) {
    size_t bit=0;
    memset(data,0,n);
    for(size_t i=0;i<n;i++) for(int b=7;b>=0;b--,bit++)
        data[i]=(unsigned char)((data[i]<<1)|(carrier[offset+bit]&1));
}
static int encode(const char *bmp_path,const char *secret_path,const char *out_path) {
    size_t bmp_n=0, secret_n=0, pixel=0;
    unsigned char *bmp=read_file(bmp_path,&bmp_n); if(!bmp)return 0;
    unsigned char *secret=read_file(secret_path,&secret_n); if(!secret){free(bmp);return 0;}
    if(!bmp_info(bmp,bmp_n,&pixel)){free(bmp);free(secret);return 0;}
    if(secret_n>UINT32_MAX){fprintf(stderr,"Error: secret file is too large (maximum 4 GiB).\n");free(bmp);free(secret);return 0;}
    const char *dot=strrchr(secret_path,'.'); char ext[4]={'t','x','t',0};
    if(dot && dot[1]) { size_t k=strlen(dot+1); if(k>3) k=3; memset(ext,0,sizeof ext); memcpy(ext,dot+1,k); }
    size_t payload_n=HEADER_META_LEN+secret_n;
    if(payload_n>(SIZE_MAX/8) || bmp_n-pixel < payload_n*8){
        fprintf(stderr,"Error: image capacity is insufficient. Need %zu carrier bytes; have %zu.\n",payload_n*8,bmp_n-pixel);
        free(bmp);free(secret);return 0;
    }
    unsigned char *payload=(unsigned char*)calloc(payload_n?payload_n:1,1);
    if(!payload){fprintf(stderr,"Memory allocation failed.\n");free(bmp);free(secret);return 0;}
    payload[0]=MAGIC[0]; payload[1]=MAGIC[1]; memcpy(payload+2,ext,4); write_le32(payload+6,(uint32_t)secret_n);
    if(secret_n) memcpy(payload+HEADER_META_LEN,secret,secret_n);
    embed_bytes(bmp,pixel,payload,payload_n);
    int ok=write_file(out_path,bmp,bmp_n);
    if(ok) printf("Encoding successful!\nSecret file : %s\nOutput image: %s\nHidden bytes: %zu\n",secret_path,out_path,secret_n);
    free(payload);free(secret);free(bmp);return ok;
}
static int decode(const char *bmp_path,const char *out_path) {
    size_t bmp_n=0,pixel=0; unsigned char *bmp=read_file(bmp_path,&bmp_n); if(!bmp)return 0;
    if(!bmp_info(bmp,bmp_n,&pixel)){free(bmp);return 0;}
    if(bmp_n-pixel < HEADER_META_LEN*8){fprintf(stderr,"Error: image is too small to contain steganography metadata.\n");free(bmp);return 0;}
    unsigned char meta[HEADER_META_LEN]; extract_bytes(bmp,pixel,meta,sizeof meta);
    if(meta[0]!=MAGIC[0] || meta[1]!=MAGIC[1]){fprintf(stderr,"Error: no supported hidden message found (magic signature mismatch).\n");free(bmp);return 0;}
    uint32_t secret_n=read_le32(meta+6);
    if((size_t)secret_n > (bmp_n-pixel)/8-HEADER_META_LEN){fprintf(stderr,"Error: hidden file size is invalid or image is incomplete.\n");free(bmp);return 0;}
    unsigned char *secret=(unsigned char*)malloc(secret_n ? secret_n : 1);
    if(!secret){fprintf(stderr,"Memory allocation failed.\n");free(bmp);return 0;}
    extract_bytes(bmp,pixel+HEADER_META_LEN*8,secret,secret_n);
    int ok=write_file(out_path,secret,secret_n);
    if(ok) printf("Decoding successful!\nInput image : %s\nRecovered file: %s\nRecovered bytes: %u\n",bmp_path,out_path,secret_n);
    free(secret);free(bmp);return ok;
}
static void usage(const char *p) {
    printf("LSB Image Steganography (24-bit BMP)\n\n"
           "Usage:\n  %s -e <input.bmp> <secret-file> [output.bmp]\n"
           "  %s -d <stego.bmp> [output-file]\n\n"
           "Examples:\n  %s -e beautiful.bmp secret.txt stego.bmp\n"
           "  %s -d stego.bmp recovered.txt\n",p,p,p,p);
}
int main(int argc,char **argv) {
    if(argc>=2 && strcmp(argv[1],"-e")==0) {
        if(argc<4 || argc>5){usage(argv[0]);return 1;}
        return encode(argv[2],argv[3],argc==5?argv[4]:"stego.bmp")?0:1;
    }
    if(argc>=2 && strcmp(argv[1],"-d")==0) {
        if(argc<3 || argc>4){usage(argv[0]);return 1;}
        return decode(argv[2],argc==4?argv[3]:"decoded.txt")?0:1;
    }
    usage(argv[0]); return 1;
}
