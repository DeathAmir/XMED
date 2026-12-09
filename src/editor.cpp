#include "xmed.h"
#include <QApplication>
#include <QMainWindow>
#include <QTableWidget>
#include <QToolBar>
#include <QFileDialog>
#include <QInputDialog>
#include <QMessageBox>
#include <QHeaderView>
#include <QStatusBar>
#include <QLabel>
#include <QDir>
#include <QFileInfo>

class Editor final : public QMainWindow {
    QTableWidget* table;
    QString current;
    QString key;
    QString keyPrompt() {
        bool ok=false;
        QString k=QInputDialog::getText(this,"Package key","64-character hexadecimal AES-256 key:",QLineEdit::Password,{},&ok);
        if(!ok) return {};
        if(XEDP::keyFromHex(k).size()!=32) { QMessageBox::warning(this,"XMED","Key must be exactly 64 hexadecimal characters."); return {}; }
        return k;
    }
    void message(const XEDP::Result& r) {
        if(r.ok) statusBar()->showMessage("Operation completed",5000);
        else QMessageBox::critical(this,"XMED",r.error);
    }
    void refresh() {
        table->setRowCount(0); if(current.isEmpty()) return;
        QString err; auto names=XEDP::list(current,XEDP::keyFromHex(key),&err);
        if(!err.isEmpty()) { QMessageBox::critical(this,"XMED",err); return; }
        for(const auto& name:names) { int row=table->rowCount(); table->insertRow(row); table->setItem(row,0,new QTableWidgetItem(name)); }
        statusBar()->showMessage(QString("%1 assets  •  %2").arg(names.size()).arg(current));
    }
    void openPack() {
        QString p=QFileDialog::getOpenFileName(this,"Open XEDP",{}, "XEDP Packages (*.xedp)");
        if(p.isEmpty()) return; QString k=keyPrompt(); if(k.isEmpty()) return;
        current=p; key=k; refresh();
    }
    void createPack() {
        QString out=QFileDialog::getSaveFileName(this,"Create XEDP",{}, "XEDP Packages (*.xedp)");
        if(out.isEmpty()) return;
        QStringList files=QFileDialog::getOpenFileNames(this,"Select assets"); if(files.isEmpty()) return;
        QString k=keyPrompt(); if(k.isEmpty()) return;
        message(XEDP::create(out,files,XEDP::keyFromHex(k)));
        current=out; key=k; refresh();
    }
    void addAssets() {
        if(current.isEmpty()) { openPack(); if(current.isEmpty()) return; }
        QStringList files=QFileDialog::getOpenFileNames(this,"Select assets to add"); if(files.isEmpty()) return;
        QString dir=QFileDialog::getExistingDirectory(this,"Select folder containing relative asset paths");
        if(dir.isEmpty()) dir=QFileInfo(files.first()).absolutePath();
        QString temp=QDir::temp().filePath("xmed-rebuild.xedp");
        QString extractDir=QDir::temp().filePath("xmed-assets"); QDir(extractDir).removeRecursively(); QDir().mkpath(extractDir);
        auto r=XEDP::extract(current,extractDir,XEDP::keyFromHex(key)); if(!r) {message(r);return;}
        for(const auto& src:files) {
            QString dst=QDir(extractDir).filePath(QDir(dir).relativeFilePath(src));
            QDir().mkpath(QFileInfo(dst).absolutePath()); QFile::remove(dst); QFile::copy(src,dst);
        }
        QDirIterator it(extractDir,QDir::Files,QDirIterator::Subdirectories); QStringList all; while(it.hasNext()) all<<it.next();
        r=XEDP::create(temp,all,XEDP::keyFromHex(key)); if(!r) {message(r);return;}
        QFile::remove(current); QFile::rename(temp,current); refresh(); statusBar()->showMessage("Assets added and package rebuilt.",5000);
    }
    void extractPack() {
        if(current.isEmpty()) return;
        QString dir=QFileDialog::getExistingDirectory(this,"Extract package"); if(dir.isEmpty()) return;
        message(XEDP::extract(current,dir,XEDP::keyFromHex(key)));
    }
    void makePatch() {
        if(current.isEmpty()) return;
        QString dir=QFileDialog::getExistingDirectory(this,"Choose updated assets folder"); if(dir.isEmpty()) return;
        QString out=QFileDialog::getSaveFileName(this,"Save patch",{}, "XEDP Patch (*.xedp)");
        if(out.isEmpty()) return;
        message(XEDP::createPatch(current,dir,out,XEDP::keyFromHex(key)));
    }
    void apply() {
        QString patch=QFileDialog::getOpenFileName(this,"Choose patch",{}, "XEDP Patch (*.xedp)");
        if(patch.isEmpty()||current.isEmpty()) return;
        QString temp=current+".patched";
        auto r=XEDP::applyPatch(current,patch,temp,XEDP::keyFromHex(key)); if(!r){message(r);return;}
        if(!QFile::remove(current)||!QFile::rename(temp,current)) { QMessageBox::critical(this,"XMED","Patch created, but replacing the original package failed. Output: "+temp); return; }
        refresh();
    }
public:
    Editor() {
        setWindowTitle("XMED | XEDP Package Studio"); resize(1000,650);
        table=new QTableWidget(this); table->setColumnCount(1); table->setHorizontalHeaderLabels({"Asset path"}); table->horizontalHeader()->setStretchLastSection(true); table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setEditTriggers(QAbstractItemView::NoEditTriggers); setCentralWidget(table);
        auto bar=addToolBar("Package"); bar->setMovable(false);
        auto add=[&](QString text,auto fn){ QAction* a=bar->addAction(text); connect(a,&QAction::triggered,this,fn); };
        add("New", [this]{createPack();}); add("Open", [this]{openPack();}); add("Add assets",[this]{addAssets();}); add("Extract",[this]{extractPack();}); bar->addSeparator(); add("Create patch",[this]{makePatch();}); add("Apply patch",[this]{apply();});
        statusBar()->showMessage("Ready — XEDP encrypted asset package editor");
    }
};
int main(int argc,char** argv) { QApplication app(argc,argv); QApplication::setApplicationName("XMED"); Editor w; w.show(); return app.exec(); }
