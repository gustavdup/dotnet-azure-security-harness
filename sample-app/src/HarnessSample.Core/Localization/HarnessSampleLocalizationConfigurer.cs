using Abp.Configuration.Startup;
using Abp.Localization.Dictionaries;
using Abp.Localization.Dictionaries.Xml;
using Abp.Reflection.Extensions;

namespace HarnessSample.Localization;

public static class HarnessSampleLocalizationConfigurer
{
    public static void Configure(ILocalizationConfiguration localizationConfiguration)
    {
        localizationConfiguration.Sources.Add(
            new DictionaryBasedLocalizationSource(HarnessSampleConsts.LocalizationSourceName,
                new XmlEmbeddedFileLocalizationDictionaryProvider(
                    typeof(HarnessSampleLocalizationConfigurer).GetAssembly(),
                    "HarnessSample.Localization.SourceFiles"
                )
            )
        );
    }
}
