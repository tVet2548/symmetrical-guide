// Host test: compile with -Icore-vm/src -lEGL -lGLESv2 and run with EGL_PLATFORM=surfaceless.
#include "gles_quad.h"

#include <EGL/egl.h>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>

namespace {

void check(bool condition, const char* message) {
    if (condition) return;
    std::fprintf(stderr, "%s (GL %#x, EGL %#x)\n", message, glGetError(), eglGetError());
    std::exit(1);
}

GLuint compile(GLenum type, const char* source) {
    const GLuint shader = glCreateShader(type);
    glShaderSource(shader, 1, &source, nullptr);
    glCompileShader(shader);
    GLint status = 0;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &status);
    check(status == GL_TRUE, "quad test shader failed to compile");
    return shader;
}

void checkPixel(int x, int y, bool highU, bool highV) {
    GLubyte actual[4]{};
    glReadPixels(x, y, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, actual);
    check(glGetError() == GL_NO_ERROR, "quad readback failed");
    check((highU ? actual[0] > 192 : actual[0] < 64) &&
          (highV ? actual[1] > 192 : actual[1] < 64) &&
          actual[2] == 0 && actual[3] == 255, "quad UV orientation or coverage changed");
}

} // namespace

int main() {
    EGLDisplay display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    check(display != EGL_NO_DISPLAY && eglInitialize(display, nullptr, nullptr),
          "could not initialize offscreen EGL");
    const EGLint configAttrs[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8, EGL_NONE
    };
    EGLConfig config;
    EGLint count = 0;
    check(eglChooseConfig(display, configAttrs, &config, 1, &count) && count == 1,
          "no GLES 3 pbuffer config");
    const EGLint ctxAttrs[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
    EGLContext context = eglCreateContext(display, config, EGL_NO_CONTEXT, ctxAttrs);
    const EGLint surfaceAttrs[] = {EGL_WIDTH, 4, EGL_HEIGHT, 4, EGL_NONE};
    EGLSurface surface = eglCreatePbufferSurface(display, config, surfaceAttrs);
    check(context != EGL_NO_CONTEXT && surface != EGL_NO_SURFACE &&
          eglMakeCurrent(display, surface, surface, context), "could not activate pbuffer");
    glViewport(0, 0, 4, 4);

    const GLuint vs = compile(GL_VERTEX_SHADER, R"(#version 300 es
layout(location=0) in vec2 position;
layout(location=1) in vec2 texCoord;
out vec2 uv;
void main() { uv = texCoord; gl_Position = vec4(position, 0, 1); }
)");
    const GLuint fs = compile(GL_FRAGMENT_SHADER, R"(#version 300 es
precision mediump float;
in vec2 uv;
out vec4 color;
void main() { color = vec4(uv, 0, 1); }
)");
    const GLuint program = glCreateProgram();
    glAttachShader(program, vs);
    glAttachShader(program, fs);
    glLinkProgram(program);
    GLint linked = 0;
    glGetProgramiv(program, GL_LINK_STATUS, &linked);
    check(linked == GL_TRUE, "quad test program failed to link");
    glUseProgram(program);

    GLuint buffer = 0;
    GLuint arrays[2]{};
    check(iosvm::initializeGlesQuad(buffer, arrays), "could not initialize shared quad geometry");
    GLuint unrelated = 0;
    glGenBuffers(1, &unrelated);
    glBindBuffer(GL_ARRAY_BUFFER, unrelated);
    glBufferData(GL_ARRAY_BUFFER, sizeof(GLfloat), nullptr, GL_STATIC_DRAW);

    for (int orientation : {0, 1, 0}) {
        glClearColor(0, 0, 1, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        iosvm::drawGlesQuad(arrays[orientation]);
        checkPixel(0, 0, false, orientation == 0);
        checkPixel(3, 3, true, orientation == 1);
    }

    std::printf("GLES quad UV orientation and reused vertex state passed (%s)\n",
                glGetString(GL_RENDERER));
    glDeleteVertexArrays(2, arrays);
    glDeleteBuffers(1, &buffer);
    glDeleteBuffers(1, &unrelated);
    glDeleteProgram(program);
    glDeleteShader(vs);
    glDeleteShader(fs);
    eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    eglDestroySurface(display, surface);
    eglDestroyContext(display, context);
    eglTerminate(display);
}
