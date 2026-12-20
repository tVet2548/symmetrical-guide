#pragma once

#include <GLES3/gl31.h>

namespace iosvm {

// The owner initializes these names once on its current EGL context.
inline bool initializeGlesQuad(GLuint& buffer, GLuint (&arrays)[2]) {
    // The linear framebuffer has top-down rows; render targets do not.
    static constexpr GLfloat vertices[32] = {
        -1, -1, 0, 1,   1, -1, 1, 1,
        -1,  1, 0, 0,   1,  1, 1, 0,
        -1, -1, 0, 0,   1, -1, 1, 0,
        -1,  1, 0, 1,   1,  1, 1, 1,
    };
    glGenBuffers(1, &buffer);
    glGenVertexArrays(2, arrays);
    if (!buffer || !arrays[0] || !arrays[1]) return false;

    glBindBuffer(GL_ARRAY_BUFFER, buffer);
    glBufferData(GL_ARRAY_BUFFER, sizeof(vertices), vertices, GL_STATIC_DRAW);
    constexpr GLsizei stride = 4 * sizeof(GLfloat);
    for (unsigned i = 0; i < 2; ++i) {
        glBindVertexArray(arrays[i]);
        const unsigned base = i * 4 * stride;
        glEnableVertexAttribArray(0);
        glEnableVertexAttribArray(1);
        glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, stride,
                              reinterpret_cast<const void*>(base));
        glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, stride,
                              reinterpret_cast<const void*>(base + 2 * sizeof(GLfloat)));
    }
    glBindVertexArray(0);
    glBindBuffer(GL_ARRAY_BUFFER, 0);
    return glGetError() == GL_NO_ERROR;
}

inline void drawGlesQuad(GLuint array) {
    glBindVertexArray(array);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    glBindVertexArray(0);
}

} // namespace iosvm
