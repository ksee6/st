/**
 * @file Terminal.hpp
 * @brief Unified terminal styling, boxes, progress, prompts, and status formatting for ::Record.
 */

#ifndef ST_RECORD_TERMINAL_HPP
#define ST_RECORD_TERMINAL_HPP

#include "../St.hpp"
#include "String.hpp"
#include "Array.hpp"
#include "Command.hpp"
#include <cstdio>
#include <cstdlib>

namespace Record {

String Bold(const String &s);
String Italic(const String &s);
String Underline(const String &s);
String Strike(const String &s);
String Dim(const String &s);

String RGB(const String &s, u8 r, u8 g, u8 b);
String RGB(const String &s, u8 r1, u8 g1, u8 b1, u8 r2, u8 g2, u8 b2);

String BRGB(const String &s, u8 r, u8 g, u8 b);
String BRGB(const String &s, u8 r1, u8 g1, u8 b1, u8 r2, u8 g2, u8 b2);

String Cyan(const String &s);
String Magenta(const String &s);
String Yellow(const String &s);
String White(const String &s);
String Black(const String &s);
String Gray(const String &s);
String Red(const String &s);
String Green(const String &s);
String Blue(const String &s);

String Box(const String &content, const String &title = "");
String Table(const Array<String> &arr);
String Link(const String &text, const String &url);

struct LinearTask {
    String total;
    String current;
    String eta;
    String message;
    double speed = 0.0;
    u64 totalRaw = 0;
    u64 currentRaw = 0;
    u64 startTime = 0;
    u64 lastUpdateTime = 0;
    String unit = "it";
    bool loading = false;
};

class Progress {
public:
    Array<LinearTask> tasks;
    String message;

    Progress();
    ~Progress();

    usz addLinearTask(u64 total, const String& unit = "it", const String& msg = "");
    void updateLinearTask(usz taskIdx, u64 current, const String& msg = "");
    void addLinearTaskDelta(usz taskIdx, u64 delta, const String& msg = "");
    void update();
    void destroy();

private:
    bool _started = false;
    bool _hiddenCursor = false;
    void _render();
    static String _formatSize(u64 bytes);
    static String _formatTime(double seconds);
};

class Spinner {
public:
    Spinner() = default;
    ~Spinner();

    void start(const String &msg = "");
    void update(const String &msg = "");
    void stop(const String &finalMsg = "", bool success = true);

private:
    bool _running = false;
    int _frame = 0;
    String _msg;
};

String ask(const String &question, const String &defaultVal = "");
String password(const String &question);
bool confirm(const String &question, bool defaultVal = true);
usz select(const String &question, const Array<String> &options);
Array<usz> multiSelect(const String &question, const Array<String> &options);
String readLine(const String &prompt, Array<String> *history = nullptr);

namespace Terminal {

inline void Success(const String &msg) { printf("%s  %s\n", Green("✓").c_str(), msg.c_str()); }
inline void Info(const String &msg)    { printf("%s  %s\n", Blue("ℹ").c_str(), msg.c_str()); }
inline void Warn(const String &msg)    { printf("%s  %s\n", Yellow("⚠").c_str(), msg.c_str()); }
inline void Error(const String &msg)   { printf("%s  %s\n", Red("✗").c_str(), msg.c_str()); }
inline void Fatal(const String &msg)   { printf("%s  %s\n", Red(Bold("✗")).c_str(), Bold(msg).c_str()); exit(1); }

} // namespace Terminal

} // namespace Record

#endif // ST_RECORD_TERMINAL_HPP
