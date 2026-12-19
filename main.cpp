#define UNICODE
#define _UNICODE
#include <windows.h>
#include <winhttp.h>
#include <commdlg.h>
#include <bcrypt.h>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <thread>
#include <atomic>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "comdlg32.lib")

static HWND g_main, g_key, g_input, g_log, g_scanFile, g_scanUrl, g_status;
static HFONT g_font;
static std::atomic_bool g_busy{false};
static const wchar_t* APP_TITLE = L"VirusTotal Desktop";

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0); MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n); return w;
}
std::string WideToUtf8(const std::wstring& s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string a(n, 0); WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &a[0], n, nullptr, nullptr); return a;
}
void Log(const std::wstring& s) {
    int len = GetWindowTextLengthW(g_log); SendMessageW(g_log, EM_SETSEL, len, len);
    SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)(s + L"\r\n").c_str());
}
std::wstring GetText(HWND h) {
    int n = GetWindowTextLengthW(h); std::wstring s(n + 1, 0); GetWindowTextW(h, &s[0], n + 1); s.resize(n); return s;
}
bool Http(const std::wstring& method, const std::wstring& path, const std::wstring& key,
          const std::wstring& contentType, const std::string& body, std::string& response) {
    HINTERNET ses = WinHttpOpen(L"VirusTotalDesktop/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
    if (!ses) return false;
    HINTERNET con = WinHttpConnect(ses, L"www.virustotal.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!con) { WinHttpCloseHandle(ses); return false; }
    HINTERNET req = WinHttpOpenRequest(con, method.c_str(), path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!req) { WinHttpCloseHandle(con); WinHttpCloseHandle(ses); return false; }
    std::wstring headers = L"x-apikey: " + key + L"\r\n";
    if (!contentType.empty()) headers += L"Content-Type: " + contentType + L"\r\n";
    BOOL ok = WinHttpSendRequest(req, headers.c_str(), (DWORD)-1L,
        body.empty() ? WINHTTP_NO_REQUEST_DATA : (LPVOID)body.data(), (DWORD)body.size(),
        (DWORD)body.size(), 0);
    if (ok) ok = WinHttpReceiveResponse(req, nullptr);
    if (ok) {
        DWORD status=0, sz=sizeof(status);
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
        char buf[8192]; DWORD got=0;
        while (WinHttpReadData(req, buf, sizeof(buf), &got) && got) response.append(buf, got);
        ok = status >= 200 && status < 300;
        if (!ok) response = "HTTP " + std::to_string(status) + ": " + response;
    }
    WinHttpCloseHandle(req); WinHttpCloseHandle(con); WinHttpCloseHandle(ses); return ok != FALSE;
}
std::wstring JsonString(const std::string& j, const std::string& key) {
    std::string needle = "\"" + key + "\""; size_t p=j.find(needle); if(p==std::string::npos) return L"";
    p=j.find(':',p); if(p==std::string::npos) return L""; p=j.find('"',p); if(p==std::string::npos) return L"";
    size_t e=j.find('"',p+1); if(e==std::string::npos) return L"";
    return Utf8ToWide(j.substr(p+1,e-p-1));
}
std::wstring JsonNumber(const std::string& j, const std::string& key) {
    std::string needle="\""+key+"\""; size_t p=j.find(needle); if(p==std::string::npos)return L"";
    p=j.find(':',p); if(p==std::string::npos)return L""; p=j.find_first_of("0123456789",p); if(p==std::string::npos)return L"";
    size_t e=j.find_first_not_of("0123456789",p); return Utf8ToWide(j.substr(p,e-p));
}
void SetBusy(bool b) {
    g_busy = b; EnableWindow(g_scanFile, !b); EnableWindow(g_scanUrl, !b);
    SetWindowTextW(g_status, b ? L"Проверка выполняется..." : L"Готово");
}
void ScanUrl() {
    std::wstring key=GetText(g_key), url=GetText(g_input);
    if(key.empty()||url.empty()){MessageBoxW(g_main,L"Введите API-ключ и URL.",APP_TITLE,MB_ICONWARNING);return;}
    if(g_busy.exchange(true))return; SetBusy(true); Log(L"Отправка URL в VirusTotal...");
    std::thread([key,url](){
        std::string body="url="+WideToUtf8(url), resp;
        bool ok=Http(L"POST",L"/api/v3/urls",key,L"application/x-www-form-urlencoded",body,resp);
        std::wstring id=JsonString(resp,"id");
        if(ok && !id.empty()){
            std::string report; bool got=Http(L"GET",L"/api/v3/analyses/"+id,key,L"", "",report);
            std::wstring status=JsonString(report,"status"), malicious=JsonNumber(report,"malicious"), suspicious=JsonNumber(report,"suspicious");
            std::wstring out=L"URL отправлен. Анализ: "+status+L"\r\nВредоносных: "+(malicious.empty()?L"—":malicious)+L", подозрительных: "+(suspicious.empty()?L"—":suspicious)+L"\r\nID: "+id;
            if(!got) out=L"URL отправлен, но отчёт пока недоступен. ID: "+id;
            PostMessageW(g_main,WM_APP+1,0,(LPARAM)new std::wstring(out));
        } else PostMessageW(g_main,WM_APP+1,0,(LPARAM)new std::wstring(L"Ошибка: "+Utf8ToWide(resp)));
        g_busy=false; PostMessageW(g_main,WM_APP+2,0,0);
    }).detach();
}
void ScanFile() {
    std::wstring key=GetText(g_key); if(key.empty()){MessageBoxW(g_main,L"Введите API-ключ.",APP_TITLE,MB_ICONWARNING);return;}
    wchar_t path[MAX_PATH]={}; OPENFILENAMEW ofn{sizeof(ofn)}; ofn.hwndOwner=g_main; ofn.lpstrFilter=L"Все файлы\0*.*\0"; ofn.lpstrFile=path; ofn.nMaxFile=MAX_PATH; ofn.Flags=OFN_FILEMUSTEXIST;
    if(!GetOpenFileNameW(&ofn))return;
    if(g_busy.exchange(true))return; SetBusy(true); Log(L"Загрузка файла в VirusTotal...");
    std::thread([key,p=std::wstring(path)](){
        HANDLE f=CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(f==INVALID_HANDLE_VALUE){PostMessageW(g_main,WM_APP+1,0,(LPARAM)new std::wstring(L"Не удалось открыть файл."));g_busy=false;PostMessageW(g_main,WM_APP+2,0,0);return;}
        LARGE_INTEGER sz; GetFileSizeEx(f,&sz);
        if(sz.QuadPart>32LL*1024*1024){CloseHandle(f);PostMessageW(g_main,WM_APP+1,0,(LPARAM)new std::wstring(L"Файл больше 32 МБ. Для больших файлов нужен отдельный upload URL API."));g_busy=false;PostMessageW(g_main,WM_APP+2,0,0);return;}
        std::string data((size_t)sz.QuadPart,0); DWORD read=0; ReadFile(f,data.data(),(DWORD)data.size(),&read,nullptr); CloseHandle(f); data.resize(read);
        std::string boundary="----VTDesktopBoundary7MA4YWxkTrZu0gW";
        std::string filename=WideToUtf8(p.substr(p.find_last_of(L"\\/")+1));
        std::string body="--"+boundary+"\r\nContent-Disposition: form-data; name=\"file\"; filename=\""+filename+"\"\r\nContent-Type: application/octet-stream\r\n\r\n"+data+"\r\n--"+boundary+"--\r\n";
        std::string resp; bool ok=Http(L"POST",L"/api/v3/files",key,Utf8ToWide("multipart/form-data; boundary="+boundary),body,resp);
        std::wstring id=JsonString(resp,"id");
        std::wstring out=ok?L"Файл загружен для анализа.\r\nAnalysis ID: "+id+L"\r\nОткройте историю/отчёт по ID на VirusTotal.":L"Ошибка загрузки: "+Utf8ToWide(resp);
        PostMessageW(g_main,WM_APP+1,0,(LPARAM)new std::wstring(out)); g_busy=false; PostMessageW(g_main,WM_APP+2,0,0);
    }).detach();
}
LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if(m==WM_CREATE){
        g_font=CreateFontW(18,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Segoe UI");
        auto label=[&](const wchar_t*t,int x,int y,int width){HWND c=CreateWindowW(L"STATIC",t,WS_CHILD|WS_VISIBLE,x,y,width,24,h,nullptr,nullptr,nullptr);SendMessageW(c,WM_SETFONT,(WPARAM)g_font,TRUE);};
        label(L"VirusTotal API key",24,20,180);
        g_key=CreateWindowW(L"EDIT",L"",WS_CHILD|WS_VISIBLE|WS_BORDER|ES_PASSWORD|ES_AUTOHSCROLL,24,48,650,32,h,(HMENU)1,nullptr,nullptr);
        label(L"URL для проверки",24,96,180);
        g_input=CreateWindowW(L"EDIT",L"https://example.com",WS_CHILD|WS_VISIBLE|WS_BORDER|ES_AUTOHSCROLL,24,124,650,32,h,(HMENU)2,nullptr,nullptr);
        g_scanUrl=CreateWindowW(L"BUTTON",L"Проверить URL",WS_CHILD|WS_VISIBLE|BS_OWNERDRAW,24,174,190,42,h,(HMENU)3,nullptr,nullptr);
        g_scanFile=CreateWindowW(L"BUTTON",L"Выбрать и проверить файл",WS_CHILD|WS_VISIBLE|BS_OWNERDRAW,230,174,250,42,h,(HMENU)4,nullptr,nullptr);
        g_status=CreateWindowW(L"STATIC",L"Готово",WS_CHILD|WS_VISIBLE,24,232,650,24,h,nullptr,nullptr,nullptr);
        g_log=CreateWindowW(L"EDIT",L"Результаты и журнал появятся здесь.",WS_CHILD|WS_VISIBLE|WS_BORDER|ES_MULTILINE|ES_AUTOVSCROLL|ES_READONLY|WS_VSCROLL,24,264,650,230,h,(HMENU)5,nullptr,nullptr);
        for(HWND c:{g_key,g_input,g_log,g_status})SendMessageW(c,WM_SETFONT,(WPARAM)g_font,TRUE);
        return 0;
    }
    if(m==WM_COMMAND){if(LOWORD(w)==3)ScanUrl();if(LOWORD(w)==4)ScanFile();return 0;}
    if(m==WM_APP+1){auto p=(std::wstring*)l;Log(*p);delete p;return 0;}
    if(m==WM_APP+2){SetBusy(false);return 0;}
    if(m==WM_CTLCOLORSTATIC||m==WM_CTLCOLOREDIT){HDC dc=(HDC)w;SetTextColor(dc,RGB(225,230,238));SetBkColor(dc,RGB(30,34,43));return (LRESULT)GetStockObject(DKGRAY_BRUSH);}
    if(m==WM_DRAWITEM){auto d=(DRAWITEMSTRUCT*)l;FillRect(d->hDC,&d->rcItem,CreateSolidBrush(RGB(55,105,190)));SetTextColor(d->hDC,RGB(255,255,255));SetBkMode(d->hDC,TRANSPARENT);DrawTextW(d->hDC,LOWORD(w)==3?L"Проверить URL":L"Выбрать и проверить файл",-1,&d->rcItem,DT_CENTER|DT_VCENTER|DT_SINGLELINE);return TRUE;}
    if(m==WM_DESTROY){PostQuitMessage(0);return 0;} return DefWindowProcW(h,m,w,l);
}
int WINAPI wWinMain(HINSTANCE inst,HINSTANCE, PWSTR,int show){
    WNDCLASSW wc{};wc.lpfnWndProc=WndProc;wc.hInstance=inst;wc.lpszClassName=L"VTDesktopWindow";wc.hCursor=LoadCursor(nullptr,IDC_ARROW);wc.hbrBackground=CreateSolidBrush(RGB(20,23,30));RegisterClassW(&wc);
    g_main=CreateWindowW(wc.lpszClassName,APP_TITLE,WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX, CW_USEDEFAULT,CW_USEDEFAULT,720,560,nullptr,nullptr,inst,nullptr);
    ShowWindow(g_main,show);MSG msg;while(GetMessageW(&msg,nullptr,0,0)){TranslateMessage(&msg);DispatchMessageW(&msg);}return 0;
}
