package com.tymo.system.api.config;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.context.annotation.Bean;
import com.tymo.common.core.utils.poi.ExcelImageHandler;
import com.tymo.system.api.RemoteFileService;
import com.tymo.system.api.handler.RemoteExcelImageHandler;

/**
 * Excel图片导入处理器
 *
 * @author tymo
 */
@AutoConfiguration
@ConditionalOnBean(RemoteFileService.class)
public class RemoteFileAutoConfiguration
{
    @Bean
    public ExcelImageHandler excelImageHandler(RemoteFileService remoteFileService)
    {
        return new RemoteExcelImageHandler(remoteFileService);
    }
}
