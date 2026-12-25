package com.tymo.system;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import com.tymo.common.security.annotation.EnableCustomConfig;
import com.tymo.common.security.annotation.EnableRyFeignClients;

/**
 * 系统模块
 * 
 * @author tymo
 */
@EnableCustomConfig
@EnableRyFeignClients
@SpringBootApplication
public class TymoSystemApplication
{
    public static void main(String[] args)
    {
        SpringApplication.run(TymoSystemApplication.class, args);
        System.out.println("(♥◠‿◠)ﾉﾞ  系统模块启动成功   ლ(´ڡ`ლ)ﾞ  \n" +
                " .-------.       ____     __        \n" +
                " |  _ _   \\      \\   \\   /  /    \n" +
                " | ( ' )  |       \\  _. /  '       \n" +
                " |(_ o _) /        _( )_ .'         \n" +
                " | (_,_).' __  ___(_ o _)'          \n" +
                " |  |\\ \\  |  ||   |(_,_)'         \n" +
                " |  | \\ `'   /|   `-'  /           \n" +
                " |  |  \\    /  \\      /           \n" +
                " ''-'   `'-'    `-..-'              ");
    }
}
