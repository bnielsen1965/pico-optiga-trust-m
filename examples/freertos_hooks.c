/*
 * freertos_hooks.c — FreeRTOS application hooks for the littlefs-linking
 * examples, compiled in ONLY when embedded in the main project.
 *
 * Standalone: these examples link a non-FreeRTOS pico-littlefs and never pull
 * in the FreeRTOS kernel, so this file is not part of the build.
 *
 * Embedded in the main project: pico-littlefs is built with
 * PICO_LFS_USE_FREERTOS=ON, which drags in the FreeRTOS kernel + heap_4.
 * Those reference two application hooks (configUSE_MALLOC_FAILED_HOOK=1 and
 * configCHECK_FOR_STACK_OVERFLOW=2 in the project's FreeRTOSConfig.h) that the
 * main firmware normally defines in src/firmware/main.c. The examples are
 * single-task and never start the scheduler, so these hooks are never called
 * in practice — they exist only to satisfy the linker.
 */

#include <pico/stdlib.h>
#include "FreeRTOS.h"
#include "task.h"

// Required by configUSE_MALLOC_FAILED_HOOK=1.
void vApplicationMallocFailedHook(void)
{
    panic("FreeRTOS heap exhausted (example)");
}

// Required by configCHECK_FOR_STACK_OVERFLOW=2.
void vApplicationStackOverflowHook(TaskHandle_t xTask, char *pcTaskName)
{
    (void)xTask;
    panic("stack overflow in task '%s' (example)", pcTaskName);
}
