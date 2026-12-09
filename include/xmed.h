#pragma once
#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QMap>
#include <functional>

#ifndef XEDP_KEY_ae
#define XEDP_KEY_ae "0000000000000000000000000000000000000000000000000000000000000000"
#endif

namespace XEDP {
struct Result {
    bool ok = false;
    QString error;
    explicit operator bool() const { return ok; }
};
struct EntryInfo {
    QString path;
    quint64 originalSize = 0;
    QByteArray sha256;
};
using Key = QByteArray;
Result create(const QString& output, const QStringList& files, const Key& key, int compressionLevel = 19);
Result createPatch(const QString& basePack, const QString& updatedFilesDirectory, const QString& patchOutput, const Key& key, int compressionLevel = 19);
Result applyPatch(const QString& basePack, const QString& patchPack, const QString& outputPack, const Key& key);
QByteArray load(const QString& packPath, const QString& assetPath, const Key& key, QString* error = nullptr);
QStringList list(const QString& packPath, const Key& key, QString* error = nullptr);
Result extract(const QString& packPath, const QString& destination, const Key& key);
Key keyFromHex(const QString& hex);
}

inline QByteArray LoadXEDP(const QString& assetPath, const QString& packPath, const QString& keyHex, QString* error = nullptr) {
    return XEDP::load(packPath, assetPath, XEDP::keyFromHex(keyHex), error);
}

#define LoadXEDP(asset, pack) XEDP::load(QStringLiteral(asset), QStringLiteral(#pack ".xedp"), XEDP::keyFromHex(QStringLiteral(XEDP_KEY_##pack)))
