#include "xmed.h"
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QDataStream>
#include <QCryptographicHash>
#include <QSet>
#include <limits>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <zstd.h>
#include <memory>

namespace {
struct Item { QString path; quint64 size=0; QByteArray hash, nonce, tag, data; };
struct Pack { bool patch=false; QList<Item> items; };
constexpr quint32 Version=1;
QByteArray digest(const QByteArray& b) { return QCryptographicHash::hash(b,QCryptographicHash::Sha256); }
bool validKey(const QByteArray& k) { return k.size()==32; }
bool crypt(bool encrypt,const QByteArray& input,const QByteArray& key,QByteArray& output,QByteArray& nonce,QByteArray& tag) {
    if(!validKey(key)) return false;
    EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
    if(!raw) return false;
    std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)> ctx(raw,EVP_CIPHER_CTX_free);
    if(encrypt) { nonce.resize(12); if(RAND_bytes(reinterpret_cast<unsigned char*>(nonce.data()),nonce.size())!=1) return false; }
    output.resize(input.size()+16);
    int n=0,total=0;
    if(EVP_CipherInit_ex(ctx.get(),EVP_aes_256_gcm(),nullptr,nullptr,nullptr,encrypt?1:0)!=1) return false;
    if(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_SET_IVLEN,nonce.size(),nullptr)!=1) return false;
    if(EVP_CipherInit_ex(ctx.get(),nullptr,nullptr,reinterpret_cast<const unsigned char*>(key.constData()),reinterpret_cast<const unsigned char*>(nonce.constData()),-1)!=1) return false;
    if(!encrypt && EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_SET_TAG,tag.size(),tag.data())!=1) return false;
    if(EVP_CipherUpdate(ctx.get(),reinterpret_cast<unsigned char*>(output.data()),&n,reinterpret_cast<const unsigned char*>(input.constData()),input.size())!=1) return false;
    total=n;
    if(EVP_CipherFinal_ex(ctx.get(),reinterpret_cast<unsigned char*>(output.data())+total,&n)!=1) return false;
    total+=n; output.resize(total);
    if(encrypt) { tag.resize(16); if(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_GET_TAG,16,tag.data())!=1) return false; }
    return true;
}
bool writePack(const QString& path,const Pack& p,const QByteArray& key) {
    if(!validKey(key)) return false;
    QSaveFile f(path); if(!f.open(QIODevice::WriteOnly)) return false;
    QDataStream s(&f); s.setVersion(QDataStream::Qt_6_0); s.setByteOrder(QDataStream::LittleEndian);
    s.writeRawData("XEDP",4); s<<Version<<quint32(p.patch?1:0)<<quint32(p.items.size());
    for(const auto& item:p.items) {
        QByteArray compressed(ZSTD_compressBound(item.data.size()),Qt::Uninitialized);
        size_t z=ZSTD_compress(compressed.data(),compressed.size(),item.data.constData(),item.data.size(),19);
        if(ZSTD_isError(z)) return false;
        compressed.resize(z);
        QByteArray nonce,tag,encrypted;
        if(!crypt(true,compressed,key,encrypted,nonce,tag)) return false;
        s<<item.path<<quint64(item.data.size())<<item.hash<<nonce<<tag<<encrypted;
        if(s.status()!=QDataStream::Ok) return false;
    }
    if(!f.commit()) return false;
    return true;
}
bool readPack(const QString& path,const QByteArray& key,Pack& p,QString* error=nullptr) {
    auto fail=[&](QString e){if(error)*error=e;return false;};
    if(!validKey(key)) return fail("Pack key must be exactly 64 hexadecimal characters.");
    QFile f(path); if(!f.open(QIODevice::ReadOnly)) return fail("Cannot open package: "+f.errorString());
    QDataStream s(&f); s.setVersion(QDataStream::Qt_6_0); s.setByteOrder(QDataStream::LittleEndian);
    char magic[4]; if(s.readRawData(magic,4)!=4||QByteArray(magic,4)!="XEDP") return fail("Invalid XEDP signature.");
    quint32 version=0,flags=0,count=0; s>>version>>flags>>count;
    if(version!=Version||count>1000000) return fail("Unsupported or corrupt XEDP package.");
    p.patch=(flags&1)!=0; p.items.clear();
    QSet<QString> paths;
    for(quint32 i=0;i<count;i++) {
        Item x; QByteArray encrypted;
        s>>x.path>>x.size>>x.hash>>x.nonce>>x.tag>>encrypted;
        if(s.status()!=QDataStream::Ok||x.path.isEmpty()||paths.contains(x.path)||x.nonce.size()!=12||x.tag.size()!=16) return fail("Corrupt package entry.");
        paths.insert(x.path);
        QByteArray compressed;
        if(!crypt(false,encrypted,key,compressed,x.nonce,x.tag)) return fail("Authentication failed. Wrong key or damaged package.");
        if(x.size>quint64(std::numeric_limits<int>::max())) return fail("Asset exceeds supported in-memory size.");
        x.data.resize(int(x.size));
        size_t actual=ZSTD_decompress(x.data.data(),x.data.size(),compressed.constData(),compressed.size());
        if(ZSTD_isError(actual)||actual!=x.size||digest(x.data)!=x.hash) return fail("Asset decompression or hash verification failed: "+x.path);
        p.items.push_back(std::move(x));
    }
    return true;
}
QString normalized(const QString& p) { return QDir::cleanPath(p).replace('\\','/'); }
XEDP::Result fail(QString e){return {false,std::move(e)};}
XEDP::Result ok(){return {true,{}};}
}
namespace XEDP {
Key keyFromHex(const QString& hex) { return QByteArray::fromHex(hex.toLatin1()); }
Result create(const QString& output,const QStringList& files,const Key& key,int) {
    if(!validKey(key)) return fail("Key must contain 64 hexadecimal characters.");
    Pack p;
    for(const QString& path:files) {
        QFile f(path); if(!f.open(QIODevice::ReadOnly)) return fail("Cannot read: "+path);
        Item x; x.path=QFileInfo(path).fileName(); x.data=f.readAll(); x.size=x.data.size(); x.hash=digest(x.data); p.items.push_back(std::move(x));
    }
    return writePack(output,p,key)?ok():fail("Failed to write package.");
}
Result createPatch(const QString& basePack,const QString& directory,const QString& patchOutput,const Key& key,int) {
    Pack base; QString error; if(!readPack(basePack,key,base,&error)) return fail(error);
    QMap<QString,QByteArray> old; for(const auto& x:base.items) old.insert(x.path,x.hash);
    Pack patch; patch.patch=true;
    QDirIterator it(directory,QDir::Files,QDirIterator::Subdirectories);
    while(it.hasNext()) {
        QString path=it.next(); QFile f(path); if(!f.open(QIODevice::ReadOnly)) return fail("Cannot read: "+path);
        QString rel=normalized(QDir(directory).relativeFilePath(path)); QByteArray data=f.readAll(); QByteArray h=digest(data);
        if(old.value(rel)!=h) { Item x; x.path=rel; x.size=data.size(); x.hash=h; x.data=std::move(data); patch.items.push_back(std::move(x)); }
    }
    return writePack(patchOutput,patch,key)?ok():fail("Failed to write patch.");
}
Result applyPatch(const QString& basePack,const QString& patchPack,const QString& outputPack,const Key& key) {
    Pack base,patch; QString error;
    if(!readPack(basePack,key,base,&error)) return fail(error);
    if(!readPack(patchPack,key,patch,&error)) return fail(error);
    if(!patch.patch) return fail("Input package is not a patch.");
    QMap<QString,Item> merged; for(auto& x:base.items) merged.insert(x.path,x);
    for(auto& x:patch.items) merged.insert(x.path,x);
    Pack result; result.items=merged.values();
    return writePack(outputPack,result,key)?ok():fail("Could not write patched package.");
}
QByteArray load(const QString& packPath,const QString& assetPath,const Key& key,QString* error) {
    Pack p; if(!readPack(packPath,key,p,error)) return {};
    QString target=normalized(assetPath);
    for(const auto& x:p.items) if(normalized(x.path)==target || QFileInfo(x.path).fileName()==target) return x.data;
    if(error)*error="Asset not found: "+assetPath;
    return {};
}
QStringList list(const QString& packPath,const Key& key,QString* error) {
    Pack p; if(!readPack(packPath,key,p,error)) return {};
    QStringList out; for(const auto& x:p.items) out<<x.path; return out;
}
Result extract(const QString& packPath,const QString& destination,const Key& key) {
    Pack p; QString error; if(!readPack(packPath,key,p,&error)) return fail(error);
    for(const auto& x:p.items) {
        QString target=QDir(destination).filePath(x.path);
        if(!QDir().mkpath(QFileInfo(target).absolutePath())) return fail("Cannot create output directory.");
        QSaveFile f(target); if(!f.open(QIODevice::WriteOnly)||f.write(x.data)!=x.data.size()||!f.commit()) return fail("Cannot extract: "+target);
    }
    return ok();
}
}
